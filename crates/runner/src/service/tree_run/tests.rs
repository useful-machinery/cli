//! The tree-run job against an injected `useful` executable and a fake capability server.

use std::collections::BTreeMap;
use std::fs;
use std::io::Write as _;
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::process::ExitStatusExt as _;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rustix::process::{Signal, getpgid, kill_process_group};
use serde_json::{Value, json};
use url::Url;

use super::activity::{RunPaths, RunRead};
use super::records::conclude;
use super::resume_loop::ResumeIntervals;
use super::{TransportResult, TreeConclusion, TreeRunDependencies};
use crate::control_protocol::{
    AssignmentPhase, HeldRunState, LiveStepState, OpenWord, OverviewRecentAssignment,
    OverviewRunElement, OverviewRunningStep, OverviewWait, RunResult, RunnerEventKind,
    StepPathPart,
};
use crate::service::assignment::test_support::{
    GITLAB_CANONICAL_URL, GitLabGrantBroker, accepted_assignment, accepted_roots,
    assert_no_runner_git_wiring, cleanup_failed, ended_assignment_reports, enqueue_transitions,
    finished_assignment_reports, finished_reports, keep_agent_logins_in, prepare_continued,
    prepare_offered, queued_assignment_reports, settled_observations, start_offered,
    start_offered_with, use_fixture_sleeper, wait_for_assignment_reports,
    wait_for_assignment_settled, wait_for_reports,
};
use crate::service::assignment::{
    AssignmentCancel, AssignmentManager, AssignmentObservation, AssignmentOffer,
    AssignmentRunControl, AssignmentRunWaitEvent, AssignmentTriggerDelivery, ExecutionReport,
    RunEvent,
};
use crate::service::source::test_support::{fixture_credential, fixture_source_broker};
use crate::service::source::{
    CommitAvailability, CredentialBrokerFailure, ProviderCredential, SourceCredentialBroker,
    WorkflowGitRevocation, WorkflowGitRevocationOutcome,
};
use crate::service::test_support::tree_fixture::{
    Fixture, OfferedTree, TREE_DIGEST, TREE_FILES, TreeFile, built_useful, fixture_sourced,
    injected_useful, issue_github_token, other_id, other_offer, per_run_log, tree_offer,
};
use crate::service::test_support::{
    fixture_sleeper, guarded_processes, process_exists, run_fixture_git,
};
use useful_execution::{
    CancellationReason, CaptureCancellation, EnvironmentSnapshot, ResolvedAttachment, ResolvedFile,
    ResolvedInput, ResolvedInputs, ResolvedJsonInput, RunActor, RunnerDiskGate,
};
use useful_runner_protocol::{
    AssignmentAnswer, AssignmentAnswerAnswer, AssignmentDecline, CancellationMode, CloudFrame,
    ContinuationOffer, ExecutionSpecInvalidReason, MAXIMUM_ORDINARY_FRAME_BYTES,
    RunControlApplication, RunControlOutcome, RunControlSkip, RunnerEnvelope, RunnerFrame,
    RunnerUnableReason, SourceDisplayRepositoryV1RunnerProjection, TreeExit, TreeExport,
    TreeProgressCredentialSubject, TreeProgressWaitCredential,
    TreeProgressWaitCredentialRequirement, TriggerDelivery, TriggerDeliveryAction,
    TriggerDeliveryApplication, TriggerDeliveryOutcome, TriggerIssueObservation, ValidationFacts,
    WorkflowTreeV1RunnerProjection, decode_cloud_frame, encode_runner_frame,
};

const RUN_URL: &str = "https://usefulmachinery.com/acme/runs/run_01k0z6r1w8f4jy2m7q9v3x5abp";

const TREE_SERVING_OWNER_FIXTURE: &str = "service::tree_run::tests::tree_serving_owner_fixture";
const TREE_SERVING_OWNER_RECORD: &str = "USEFUL_TEST_TREE_SERVING_OWNER_RECORD";

const OWNER_DEATH_TREE_FILES: &[TreeFile] = &[TreeFile {
    path: "workflow.yaml",
    bytes: br#"schemaVersion: 1
name: ownerDeath
environmentPassthrough: [RECORD]
steps:
  hold:
    kind: cmd
    command:
      argv: [sh, -c, 'sleep 300 & printf "%s %s\n" "$$" "$!" > "$RECORD"; wait']
"#,
    executable: false,
}];

#[tokio::test]
#[ignore = "launched only as the serving process that the tree-run owner-death test kills"]
async fn tree_serving_owner_fixture() {
    let record = std::env::var(TREE_SERVING_OWNER_RECORD).expect("guarded step record path");
    let mut fixture = fixture_sourced(
        TREE_DIGEST,
        "exited",
        "null",
        &[("RECORD", &record)],
        None,
        tuned(super::command::SHORT_COMMAND_BOUND),
        fixture_source_broker,
        OfferedTree {
            files: OWNER_DEATH_TREE_FILES,
            useful: |_| built_useful(),
        },
    );
    let tree = fixture.offer.execution_spec.workflow_tree.as_mut().unwrap();
    tree.digest = validated_digest(&built_useful(), OWNER_DEATH_TREE_FILES);
    tree.bindings = json!({});
    tree.resolution = json!({});
    tree.stop_before = None;

    let reports = execute(&mut fixture).await;
    panic!("tree run finished before its serving process was killed: {reports:?}");
}

#[tokio::test]
async fn abrupt_serving_owner_death_stops_a_tree_runs_guarded_step() {
    use crate::service::test_support::with_watchdog;

    let temporary = tempfile::tempdir().expect("create tree-run owner-death fixture root");
    let record = temporary.path().join("guarded-processes");
    let mut owner = tokio::process::Command::new(
        std::env::current_exe().expect("locate the runner test executable"),
    )
    .args([
        "--ignored",
        "--exact",
        TREE_SERVING_OWNER_FIXTURE,
        "--nocapture",
    ])
    .env("TMPDIR", temporary.path())
    .env(TREE_SERVING_OWNER_RECORD, &record)
    .stdin(Stdio::null())
    .stdout(Stdio::null())
    .kill_on_drop(true)
    .spawn()
    .expect("launch the tree-run serving fixture");

    let sleeper = fixture_sleeper();
    let (leader, descendant) = with_watchdog(async {
        tokio::select! {
            processes = async {
                loop {
                    if let Some(processes) = guarded_processes(&record) {
                        break processes;
                    }
                    sleeper.sleep(Duration::from_millis(10)).await;
                }
            } => processes,
            status = owner.wait() => panic!("tree-run serving fixture exited early: {status:?}"),
        }
    })
    .await
    .expect("tree run's guarded step did not hold");
    for member in [leader, descendant] {
        assert_eq!(getpgid(Some(member)), Ok(leader));
    }

    owner
        .start_kill()
        .expect("kill the tree-run serving process");
    let status = owner
        .wait()
        .await
        .expect("reap the tree-run serving process");
    assert_eq!(status.signal(), Some(Signal::KILL.as_raw()));

    let quiesced = with_watchdog(async {
        while [leader, descendant].into_iter().any(process_exists) {
            sleeper.sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    if let Err(expired) = quiesced {
        let _ = kill_process_group(leader, Signal::KILL);
        panic!("tree run's guarded processes outlived their serving owner: {expired}");
    }
}

/// `TREE_FILES` whose root binds `verify` to a workflow definition and starts on a run of that
/// definition ending `broken`, binding its one optional input from the run's event. Its
/// steps name their program `sh`, not a path, as the built `useful` requires.
const DEFINITION_BOUND_TREE_FILES: &[TreeFile] = &[
    TreeFile {
        path: "workflow.yaml",
        bytes: b"schemaVersion: 1\nname: build\ninputs:\n  note:\n    kind: text\n    optional: true\nsteps:\n  build:\n    kind: cmd\n    command:\n      argv: [sh, -c, 'exit 0']\n  review:\n    kind: cmd\n    dependsOn: [build]\n    command:\n      argv: [sh, -c, 'exit 0']\nbindings:\n  verify: {kind: definition}\ntriggers:\n  repair:\n    on: {definition: $verify, outcome: broken}\n    inputs:\n      note: event.runId\n",
        executable: false,
    },
    TreeFile {
        path: "bin/check.sh",
        bytes: b"#!/bin/sh\nexit 0\n",
        executable: true,
    },
];

/// An edge-scheduled tree: its root's steps `build` and `review` are `workflow` steps, the
/// steps the runtime holds before, each naming a child file of one `cmd` step.
const EDGE_TREE_FILES: &[TreeFile] = &[
    TreeFile {
        path: "workflow.yaml",
        bytes: b"schemaVersion: 1\noutcomes: [landed, failed]\nsteps:\n  build:\n    kind: workflow\n    workflow: build.yaml\n    on:\n      done: review\n      failed: exit.failed\n  review:\n    kind: workflow\n    workflow: review.yaml\n    on:\n      done: exit.landed\n      failed: exit.failed\n",
        executable: false,
    },
    TreeFile {
        path: "build.yaml",
        bytes: EDGE_TREE_STAGE,
        executable: false,
    },
    TreeFile {
        path: "review.yaml",
        bytes: EDGE_TREE_STAGE,
        executable: false,
    },
];

/// A child of `EDGE_TREE_FILES`' root: one `cmd` step whose verdict is its outcome.
const EDGE_TREE_STAGE: &[u8] = b"schemaVersion: 1\noutcomes: [done, failed]\noutcome:\n  from: outputs.decide.verdict\n  onFailure: failed\nsteps:\n  decide:\n    kind: cmd\n    command:\n      argv: [/bin/sh, -c, 'printf done > verdict.txt']\n    outputs:\n      verdict:\n        kind: text\n        from: path\n        path: verdict.txt\n";

/// The resume loop's intervals in the tests, in milliseconds.
const TEST_INTERVALS: ResumeIntervals = ResumeIntervals {
    held: Duration::from_millis(20),
    unavailable: Duration::from_millis(40),
    record: Duration::from_millis(10),
};

/// The fixture's tree-run dependencies on the test intervals, each short `useful` command
/// abandoned once `bound` passes.
fn tuned(bound: Duration) -> impl FnOnce(TreeRunDependencies) -> TreeRunDependencies {
    move |dependencies| {
        dependencies
            .with_resume_intervals(TEST_INTERVALS)
            .with_command_bound(bound)
    }
}

/// A manager whose next offer is a tree run of `TREE_FILES`, the injected `useful`
/// reporting `published_digest` and leaving a record in `state` with `outcome`.
fn fixture(published_digest: &str, state: &str, outcome: &str) -> Fixture {
    fixture_with(published_digest, state, outcome, &[])
}

/// `fixture`, with `variables` added to the daemon's environment and the resume loop's
/// intervals in milliseconds.
fn fixture_with(
    published_digest: &str,
    state: &str,
    outcome: &str,
    variables: &[(&str, &str)],
) -> Fixture {
    fixture_recording(published_digest, state, outcome, variables, None)
}

/// `fixture_with`, the manager recording its telemetry to `recorder`.
fn fixture_recording(
    published_digest: &str,
    state: &str,
    outcome: &str,
    variables: &[(&str, &str)],
    recorder: Option<Arc<crate::telemetry::Recorder>>,
) -> Fixture {
    fixture_bounded(
        published_digest,
        state,
        outcome,
        variables,
        recorder,
        super::command::SHORT_COMMAND_BOUND,
    )
}

/// `fixture_recording`, each short `useful` command abandoned once `bound` passes.
fn fixture_bounded(
    published_digest: &str,
    state: &str,
    outcome: &str,
    variables: &[(&str, &str)],
    recorder: Option<Arc<crate::telemetry::Recorder>>,
    bound: Duration,
) -> Fixture {
    fixture_sourced(
        published_digest,
        state,
        outcome,
        variables,
        recorder,
        tuned(bound),
        fixture_source_broker,
        TREE_FILES,
    )
}

fn logged_lines(log: &Path, name: &str) -> Vec<String> {
    fs::read_to_string(log.join(name))
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect()
}

async fn execute(fixture: &mut Fixture) -> Vec<ExecutionReport> {
    assert_eq!(
        prepare_offered(&mut fixture.manager, &fixture.offer).await,
        None
    );
    if fixture.offer.execution_spec.source.is_none() {
        assert!(accepted_assignment(&fixture.manager).workflow_git.is_none());
    }
    start_offered(&mut fixture.manager, &fixture.offer).spawn();
    finished_reports(&mut fixture.manager).await
}

#[tokio::test]
async fn published_tree_runs_once_and_reports_the_chosen_outcome() {
    let mut fixture = fixture(TREE_DIGEST, "exited", "\"planned\"");
    let reports = execute(&mut fixture).await;

    let requested = fixture.capability_requests.lock().unwrap().clone();
    assert_eq!(requested.len(), 1);
    assert_eq!(requested[0]["digest"], TREE_DIGEST);
    assert_eq!(
        requested[0]["files"],
        json!(["bin/check.sh", "workflow.yaml"])
    );
    assert_eq!(logged_lines(&fixture.log, "check.mode"), ["executable"]);
    assert_eq!(logged_lines(&fixture.log, "workflow.mode"), ["plain"]);

    let private = format!("/{}/private", fixture.offer.assignment_id);
    let publish = logged_lines(&fixture.log, "publish.args");
    assert_eq!(publish[..3], ["workflow", "definition", "publish"]);
    assert!(publish[3].ends_with(&format!("{private}/tree")));
    assert_eq!(publish[4], "--bindings");
    assert_eq!(publish[6], "--json");
    let bindings: Value =
        serde_json::from_slice(&fs::read(fixture.log.join("bindings.json")).unwrap()).unwrap();
    assert_eq!(
        bindings["linearTeam"],
        json!({"kind": "linear.team", "value": "ENG"})
    );
    let publish_env = logged_lines(&fixture.log, "publish.env");
    assert!(
        publish_env
            .iter()
            .any(|line| line.starts_with("USEFUL_HOME=")
                && line.ends_with(&format!("{private}/home")))
    );

    let create = logged_lines(&fixture.log, "create.args");
    assert_eq!(
        create[..4],
        [
            "workflow",
            "run",
            "create",
            "def_01k0z6r1w8f4jy2m7q9v3x5loc"
        ]
    );
    let argument = |flag: &str| {
        create
            .iter()
            .position(|argument| argument == flag)
            .map(|index| create[index + 1].clone())
    };
    assert!(
        argument("--execution-root")
            .unwrap()
            .ends_with(&format!("/{}/workspace", fixture.offer.assignment_id))
    );
    assert!(create.contains(&"--owner=Ada Lovelace".to_owned()));
    assert_eq!(argument("--external"), Some(format!("url={RUN_URL}")));
    assert_eq!(argument("--pause-before").as_deref(), Some("review"));
    assert_eq!(create.last().map(String::as_str), Some("--json"));
    // The daemon's environment reaches the runtime whole; its own admission filters
    // each step.
    let create_env = logged_lines(&fixture.log, "create.env");
    assert!(create_env.contains(&"GITHUB_TOKEN=daemon-github-token".to_owned()));
    assert!(
        create_env
            .iter()
            .any(|line| line.starts_with("USEFUL_HOME="))
    );

    let workflow_states = reports
        .iter()
        .filter_map(|report| match report {
            ExecutionReport::Transition { workflow_event, .. } => Some(workflow_event.clone()),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert!(matches!(reports.first(), Some(ExecutionReport::Started)));
    assert_eq!(workflow_states.len(), 1);
    assert_eq!(workflow_states[0]["eventType"], "workflow_state_changed");
    assert_eq!(workflow_states[0]["to"]["state"], "succeeded");
    let Some(ExecutionReport::TreeFinished {
        final_execution_event_sequence,
        outcome,
        exit,
        ..
    }) = reports.last()
    else {
        panic!("expected a tree finish: {reports:#?}");
    };
    assert_eq!(*final_execution_event_sequence, 1);
    assert_eq!(outcome["outcome"], "succeeded");
    assert_eq!(
        exit,
        &TreeExit {
            chosen_outcome: Some("planned".to_owned()),
            mirror: Vec::new(),
            claim_release: false,
            exports: Vec::new(),
        }
    );
}

#[tokio::test]
async fn tree_run_create_passes_the_offered_actor() {
    let id = "prn_00000000000000000000000001";
    let member_fields = ["kind=member".to_owned(), format!("id={id}")];
    for (actor, expected) in [
        (
            RunActor::member(id, Some("-Ada")).unwrap(),
            [member_fields.as_slice(), &["name=-Ada".to_owned()]].concat(),
        ),
        (RunActor::member(id, None).unwrap(), member_fields.to_vec()),
        (RunActor::App, vec!["kind=app".to_owned()]),
    ] {
        let mut fixture = fixture(TREE_DIGEST, "exited", "\"planned\"");
        fixture.offer.actor = actor;
        execute(&mut fixture).await;

        let create = logged_lines(&fixture.log, "create.args");
        let actual: Vec<_> = create
            .windows(2)
            .filter(|pair| pair[0] == "--actor")
            .map(|pair| &pair[1])
            .collect();
        assert_eq!(actual, expected.iter().collect::<Vec<_>>());
    }
}

/// The fixture's assignment as the overview lists it once its terminal report is
/// acknowledged and its workspace released, the one recent assignment.
async fn recent_entry(fixture: &mut Fixture) -> OverviewRecentAssignment {
    settled_observations(&mut fixture.manager).await;
    let recent = fixture.manager.overview_assignments().recent_assignments;
    let [entry] = <[_; 1]>::try_from(recent)
        .unwrap_or_else(|recent| panic!("one recent assignment: {recent:#?}"));
    assert_eq!(entry.assignment_id, fixture.offer.assignment_id);
    assert_eq!(entry.run_id, fixture.offer.run_id);
    entry
}

// A tree run that exited with an outcome is listed as recent with its result and that
// outcome.
#[tokio::test]
async fn a_finished_tree_run_is_listed_as_recent_with_its_chosen_outcome() {
    let mut fixture = fixture(TREE_DIGEST, "exited", "\"planned\"");
    execute(&mut fixture).await;

    let entry = recent_entry(&mut fixture).await;
    assert_eq!(entry.result, OpenWord::Known(RunResult::Succeeded));
    assert_eq!(entry.chosen_outcome.as_deref(), Some("planned"));
    assert_eq!(entry.failure_code, None);
    assert_eq!(entry.interruption_cause, None);
}

/// The values that follow each `--source-revision` on the fixture's `create`, in order.
fn source_revision_arguments(log: &Path) -> Vec<String> {
    let create = logged_lines(log, "create.args");
    create
        .windows(2)
        .filter(|pair| pair[0] == "--source-revision")
        .map(|pair| pair[1].clone())
        .collect()
}

fn no_source_offer(fixture: &mut Fixture) {
    let spec = &mut fixture.offer.execution_spec;
    spec.schema_version = 4;
    spec.source = None;
    spec.source_display_snapshot = None;
    let tree = spec.workflow_tree.as_ref().unwrap();
    spec.capacity.source_closure_digest.value =
        tree.digest.strip_prefix("sha256:").unwrap().to_owned();
}

#[tokio::test]
async fn tree_run_with_no_source_starts_in_an_empty_workspace_without_git_access() {
    let (mut fixture, broker) = gitlab_tree_fixture();
    no_source_offer(&mut fixture);
    let reports = execute(&mut fixture).await;
    assert!(matches!(
        reports.last(),
        Some(ExecutionReport::TreeFinished { .. })
    ));
    assert_eq!(broker.issued_preparation(), 0);
    assert_eq!(broker.revoked_preparation(), 0);
    assert_eq!(broker.issued_workflow_git(), 0);
    assert!(source_revision_arguments(&fixture.log).is_empty());
    let create = logged_lines(&fixture.log, "create.args");
    assert!(create.windows(2).any(|pair| pair[0] == "--execution-root"
        && pair[1].ends_with(&format!("/{}/workspace", fixture.offer.assignment_id))));
    assert!(logged_lines(&fixture.log, "create.workspace").is_empty());
}

/// A definition commit of the schema-3 offers, distinct from the workspace commit.
const DEFINITION_COMMIT: &str = "fedcba9876543210fedcba9876543210fedcba98";

/// A schema-3 offer that carries a distinct definition commit alongside the fixture's
/// workspace commit and the optional selected workspace branch.
fn schema_3_offer(fixture: &mut Fixture, workspace_branch: Option<&str>) {
    let spec = &mut fixture.offer.execution_spec;
    spec.schema_version = 3;
    DEFINITION_COMMIT.clone_into(
        &mut spec
            .source
            .as_mut()
            .unwrap()
            .workflow_definition_source
            .commit_oid,
    );
    spec.workspace_branch = workspace_branch.map(str::to_owned);
    let commit = spec
        .source
        .as_ref()
        .unwrap()
        .primary_workspace_source
        .commit_oid
        .clone();
    spec.workspace_membership = Some(useful_runner_protocol::WorkspaceMembership {
        repository_connection_id: spec
            .source
            .as_ref()
            .unwrap()
            .primary_workspace_source
            .repository_connection_id
            .clone(),
        provider_kind: "github".to_owned(),
        provider_repository_id: "1234".to_owned(),
        object_format: "sha1".to_owned(),
        workspace_commit_oid: commit.clone(),
        witness: useful_runner_protocol::WorkspaceWitness {
            reference: format!("refs/heads/{}", workspace_branch.unwrap_or("main")),
            tip_oid: commit,
            relationship: "equal".to_owned(),
            observed_at: "2026-10-18T12:00:00Z".to_owned(),
        },
        change_request: None,
    });
}

// The runtime's `create` names the pinned source as the engine path sets it, each name and value
// one argument after the option.
#[tokio::test]
async fn create_names_the_pinned_source_of_each_spec_schema() {
    let mut schema_2 = fixture(TREE_DIGEST, "exited", "\"planned\"");
    let commit = schema_2
        .offer
        .execution_spec
        .source
        .as_ref()
        .unwrap()
        .primary_workspace_source
        .commit_oid
        .clone();
    assert_eq!(
        schema_2
            .offer
            .execution_spec
            .source
            .as_ref()
            .unwrap()
            .source_branch,
        "main"
    );
    execute(&mut schema_2).await;
    assert_eq!(
        source_revision_arguments(&schema_2.log),
        [format!("commit={commit}"), "branch=main".to_owned()]
    );

    let mut on_a_branch = fixture(TREE_DIGEST, "exited", "\"planned\"");
    schema_3_offer(&mut on_a_branch, Some("feature/x"));
    execute(&mut on_a_branch).await;
    let commit = &on_a_branch
        .offer
        .execution_spec
        .source
        .as_ref()
        .unwrap()
        .primary_workspace_source
        .commit_oid;
    assert_eq!(
        source_revision_arguments(&on_a_branch.log),
        [format!("commit={commit}"), "branch=feature/x".to_owned()]
    );

    let mut without_a_branch = fixture(TREE_DIGEST, "exited", "\"planned\"");
    schema_3_offer(&mut without_a_branch, None);
    execute(&mut without_a_branch).await;
    let commit = &without_a_branch
        .offer
        .execution_spec
        .source
        .as_ref()
        .unwrap()
        .primary_workspace_source
        .commit_oid;
    assert_eq!(
        source_revision_arguments(&without_a_branch.log),
        [format!("commit={commit}")]
    );
}

// A run that succeeded and chose an outcome its workflow names `failed` finishes
// `succeeded`, that outcome its chosen one.
#[tokio::test]
async fn succeeded_run_choosing_an_outcome_named_failed_finishes_succeeded() {
    let mut fixture = fixture_with(
        TREE_DIGEST,
        "exited",
        "\"failed\"",
        &[("TREE_TEST_RESULT", r#"{"outcome":"succeeded"}"#)],
    );
    let reports = execute(&mut fixture).await;

    let Some(ExecutionReport::TreeFinished { outcome, .. }) = reports.last() else {
        panic!("expected a tree finish: {reports:#?}");
    };
    assert_eq!(outcome["outcome"], "succeeded");
    assert_eq!(chosen_outcome(&reports).as_deref(), Some("failed"));
}

// A run that failed and chose its `onFailure` outcome `blocked` finishes `failed`
// with its result's primary issue, `blocked` its chosen outcome.
#[tokio::test]
async fn failed_run_choosing_its_on_failure_outcome_finishes_failed() {
    let mut fixture = fixture_with(
        TREE_DIGEST,
        "exited",
        "\"blocked\"",
        &[("TREE_TEST_RESULT", BUILD_FAILED)],
    );
    let reports = execute(&mut fixture).await;

    let Some(ExecutionReport::TreeFinished { outcome, .. }) = reports.last() else {
        panic!("expected a tree finish: {reports:#?}");
    };
    assert_eq!(outcome["outcome"], "failed");
    let failed: Value = serde_json::from_str(BUILD_FAILED).unwrap();
    assert_eq!(outcome["primaryIssue"], failed["primaryIssue"]);
    assert_eq!(chosen_outcome(&reports).as_deref(), Some("blocked"));
}

// A failed tree run is listed as recent with the failure code its reported outcome
// gives.
#[tokio::test]
async fn a_failed_tree_run_is_listed_as_recent_with_its_failure_code() {
    let mut fixture = fixture_with(
        TREE_DIGEST,
        "exited",
        "\"blocked\"",
        &[("TREE_TEST_RESULT", BUILD_FAILED)],
    );
    let reports = execute(&mut fixture).await;
    let Some(ExecutionReport::TreeFinished { outcome, .. }) = reports.last() else {
        panic!("expected a tree finish: {reports:#?}");
    };
    let code = outcome["primaryIssue"]["detail"]["code"].as_str().unwrap();

    let entry = recent_entry(&mut fixture).await;
    assert_eq!(entry.result, OpenWord::Known(RunResult::Failed));
    assert_eq!(entry.failure_code.as_deref(), Some(code));
    assert_eq!(entry.chosen_outcome.as_deref(), Some("blocked"));
}

// A created run whose last command's document carries no settled result finishes by
// the result its current attempt recorded published, as an adopted record does.
#[tokio::test]
async fn exited_run_without_a_settled_document_finishes_by_its_recorded_result() {
    let mut fixture = fixture_with(
        TREE_DIGEST,
        "exited",
        "\"blocked\"",
        &[("TREE_TEST_RESULT", "{}")],
    );
    let (failed_step, issue) = build_failure();
    stage(
        &fixture.log,
        "exited",
        "",
        "state.json",
        &attempt_state("workflow_failed", published_result(), json!([failed_step])),
    );
    stage(
        &fixture.log,
        "exited",
        "attempts/000001/result",
        "result.json",
        &published_failure(&issue),
    );
    let reports = execute(&mut fixture).await;

    let payload = finished_payload(&reports, &fixture.offer);
    assert_eq!(payload["outcome"]["outcome"], "failed");
    assert_eq!(payload["outcome"]["primaryIssue"], issue);
    assert_eq!(
        payload["diagnostic"],
        json!({ "stage": "tree_run_adopted_failure" })
    );
    assert_eq!(payload["chosenOutcome"], "blocked");
}

/// The execution credential `GitHubSourceBroker` issues.
const WORKFLOW_GIT_TOKEN: &str = "ghs_fixture-workflow-git";

/// A GitHub project's source broker for the fixture repository: preparation reads it with
/// the fixture's provider token and no canonical origin, and each execution credential it
/// issues, which it counts, names the repository as the origin.
struct GitHubSourceBroker {
    origin: String,
    issued_workflow_git: AtomicUsize,
    credential_expiry: time::OffsetDateTime,
}

impl GitHubSourceBroker {
    fn new(source: &Path) -> Self {
        Self {
            origin: Url::from_file_path(source).unwrap().to_string(),
            issued_workflow_git: AtomicUsize::new(0),
            credential_expiry: useful_support::utc_now() + time::Duration::hours(1),
        }
    }
}

impl SourceCredentialBroker for GitHubSourceBroker {
    fn issue(
        &self,
        _: &str,
        _: &CaptureCancellation,
    ) -> Result<ProviderCredential, CredentialBrokerFailure> {
        Ok(fixture_credential(
            self.origin.clone(),
            "fixture-provider-token",
        ))
    }

    fn commit_availability(
        &self,
        _: &str,
        _: &CaptureCancellation,
    ) -> Result<CommitAvailability, CredentialBrokerFailure> {
        Err(CredentialBrokerFailure::Unavailable)
    }

    fn issue_workflow_git(
        &self,
        _: &str,
        _: &CaptureCancellation,
    ) -> Result<ProviderCredential, CredentialBrokerFailure> {
        self.issued_workflow_git.fetch_add(1, Ordering::SeqCst);
        let mut credential = fixture_credential(self.origin.clone(), WORKFLOW_GIT_TOKEN);
        credential.expires_at = self.credential_expiry;
        Ok(credential)
    }

    fn revoke_workflow_git(
        &self,
        _: &str,
        _: &[u8],
    ) -> Result<WorkflowGitRevocation, CredentialBrokerFailure> {
        Ok(WorkflowGitRevocation::GitHub {
            issuance_id: "wgi_fixture".to_owned(),
            outcome: WorkflowGitRevocationOutcome::Revoked,
            provider_expires_at: self.credential_expiry,
        })
    }
}

/// Parses `git config --get-regexp` output into its keys and values.
fn git_config_entries(output: &str) -> BTreeMap<String, String> {
    output
        .lines()
        .map(|line| {
            let (key, value) = line.split_once(' ').unwrap_or((line, ""));
            (key.to_owned(), value.to_owned())
        })
        .collect()
}

/// A tree run on a GitHub project whose run fails in `build`, so its workspace is retained:
/// its source broker, which counts each execution credential it issues, and the scripted
/// runtime observing its Git access under a `HOME` whose global configuration names a
/// helper that writes the returned marker when it runs.
fn github_tree_fixture() -> (Fixture, Arc<GitHubSourceBroker>, PathBuf) {
    let mut github = None;
    let fixture = fixture_sourced(
        TREE_DIGEST,
        "exited",
        "\"failed\"",
        &[("TREE_TEST_RESULT", BUILD_FAILED)],
        None,
        tuned(super::command::SHORT_COMMAND_BOUND),
        |source| -> Arc<dyn SourceCredentialBroker> {
            let broker = Arc::new(GitHubSourceBroker::new(source));
            github = Some(Arc::clone(&broker));
            broker
        },
        TREE_FILES,
    );
    let home = fixture.log.join("git-home");
    fs::create_dir(&home).unwrap();
    let marker = fixture.log.join("global-helper-ran");
    let global_helper = fixture.log.join("global-helper");
    fs::write(
        &global_helper,
        format!(
            "#!/bin/sh\n: > '{}'\nprintf 'username=global\\npassword=global-token\\n\\n'\n",
            marker.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&global_helper, fs::Permissions::from_mode(0o755)).unwrap();
    fs::write(
        home.join(".gitconfig"),
        format!("[credential]\n\thelper = {}\n", global_helper.display()),
    )
    .unwrap();
    (fixture, github.unwrap(), marker)
}

/// Asserts what the scripted runtime's `command` observed of the workspace's Git access:
/// the runner's relay wiring for `github`'s origin in the workspace's configuration, a
/// credential request for that origin answered with the credential Cloud issues, and the
/// host's global helper, which would write `marker`, not consulted.
fn assert_relay_observed(log: &Path, command: &str, github: &GitHubSourceBroker, marker: &Path) {
    let configured =
        git_config_entries(&fs::read_to_string(log.join(format!("{command}.git-config"))).unwrap());
    let scoped_helper = format!("credential.{}.helper", github.origin);
    assert_eq!(configured.len(), 3, "{configured:#?}");
    assert_eq!(
        configured.get("credential.helper").map(String::as_str),
        Some("")
    );
    assert_eq!(
        configured.get("credential.usehttppath").map(String::as_str),
        Some("true")
    );
    assert!(
        configured
            .get(&scoped_helper)
            .is_some_and(|helper| !helper.is_empty()),
        "{configured:#?}"
    );
    assert_eq!(
        fs::read_to_string(log.join(format!("{command}.credential.status"))).unwrap(),
        "0\n"
    );
    assert!(
        logged_lines(log, &format!("{command}.credential"))
            .contains(&format!("password={WORKFLOW_GIT_TOKEN}")),
        "the relay did not answer the credential request"
    );
    assert!(
        !marker.exists(),
        "the host's global credential helper was consulted"
    );
}

// A tree run on a GitHub project runs with the runner's Git read relay for its origin in the
// workspace, which answers a credential request for that origin with the credential Cloud
// issues and resets the host's global helpers, and leaves no wiring in the retained
// workspace.
#[tokio::test]
async fn github_tree_assignment_runs_its_steps_over_the_relay_for_its_origin() {
    let (mut fixture, github, marker) = github_tree_fixture();
    assert_eq!(
        prepare_offered(&mut fixture.manager, &fixture.offer).await,
        None
    );
    let (workspace, private) = accepted_roots(&fixture.manager);

    start_offered(&mut fixture.manager, &fixture.offer).spawn();
    let reports = finished_reports(&mut fixture.manager).await;
    assert!(
        matches!(reports.last(), Some(ExecutionReport::TreeFinished { outcome, .. })
            if outcome["outcome"] == "failed"),
        "{reports:#?}"
    );

    assert_relay_observed(&fixture.log, "create", &github, &marker);
    assert_eq!(github.issued_workflow_git.load(Ordering::SeqCst), 1);
    assert_no_runner_git_wiring(&workspace, &private);
}

/// A tree run offered on a GitLab project as Cloud admits one: schema 2 with both pins
/// at the workspace commit and the GitLab display snapshot, its workspace checked out
/// over the Cloud relay through the returned broker's read grants. The run fails, so
/// its workspace is retained for inspection.
fn gitlab_tree_fixture() -> (Fixture, Arc<GitLabGrantBroker>) {
    let mut gitlab = None;
    let mut fixture = fixture_sourced(
        TREE_DIGEST,
        "exited",
        "\"failed\"",
        &[("TREE_TEST_RESULT", BUILD_FAILED)],
        None,
        tuned(super::command::SHORT_COMMAND_BOUND),
        |source| -> Arc<dyn SourceCredentialBroker> {
            let broker = Arc::new(GitLabGrantBroker::new(source));
            gitlab = Some(Arc::clone(&broker));
            broker
        },
        TREE_FILES,
    );
    let spec = &mut fixture.offer.execution_spec;
    assert_eq!(spec.schema_version, 2);
    spec.source
        .as_mut()
        .unwrap()
        .primary_workspace_source
        .provider_kind = "gitlab".to_owned();
    spec.source_display_snapshot.as_mut().unwrap().repository =
        SourceDisplayRepositoryV1RunnerProjection {
            provider_kind: "gitlab".to_owned(),
            instance_url: Some("https://gitlab.com".to_owned()),
            full_name: "group/sub/project".to_owned(),
        };
    (fixture, gitlab.unwrap())
}

// A definition-backed GitLab run fetches its commit over the relay with preparation grants alone,
// revokes them, and runs its tree against the credential-free canonical origin, which its retained
// workspace keeps.
#[tokio::test]
async fn gitlab_tree_assignment_prepares_over_the_relay_and_runs_without_relay_wiring() {
    let (mut fixture, gitlab) = gitlab_tree_fixture();
    assert_eq!(
        prepare_offered(&mut fixture.manager, &fixture.offer).await,
        None
    );
    // The first grant expires inside the 30-second margin, so preparation renews it.
    assert_eq!(gitlab.issued_preparation(), 2);
    assert_eq!(gitlab.revoked_preparation(), 2);
    let (workspace, private) = accepted_roots(&fixture.manager);
    assert_eq!(
        run_fixture_git(&workspace, &["rev-parse", "HEAD"]),
        fixture
            .offer
            .execution_spec
            .source
            .as_ref()
            .unwrap()
            .primary_workspace_source
            .commit_oid
    );
    assert_eq!(
        run_fixture_git(&workspace, &["remote", "get-url", "origin"]),
        GITLAB_CANONICAL_URL
    );
    assert_no_runner_git_wiring(&workspace, &private);

    start_offered(&mut fixture.manager, &fixture.offer).spawn();
    let reports = finished_reports(&mut fixture.manager).await;
    assert!(
        matches!(reports.last(), Some(ExecutionReport::TreeFinished { outcome, .. })
            if outcome["outcome"] == "failed"),
        "{reports:#?}"
    );
    assert_eq!(gitlab.issued_workflow_git(), 0);
    assert!(
        logged_lines(&fixture.log, "create.env")
            .iter()
            .all(|line| !line.starts_with("GIT_") && !line.contains("grg_fixture-grant")),
        "the runtime received runner Git wiring"
    );
    assert_eq!(
        run_fixture_git(&workspace, &["remote", "get-url", "origin"]),
        GITLAB_CANONICAL_URL
    );
    assert_no_runner_git_wiring(&workspace, &private);
}

const KEPT_CLAUDE_CODE_TOKEN: &str = "sk-ant-oat01-kept-claude-code-token";

/// Has the fixture's manager keep its agent logins in a directory of a new state directory,
/// holding `KEPT_CLAUDE_CODE_TOKEN` as its Claude Code login; answers the state directory,
/// which the caller keeps, and the token file.
fn keep_claude_code_token(fixture: &mut Fixture) -> (tempfile::TempDir, PathBuf) {
    let state = tempfile::tempdir().unwrap();
    let directory = crate::agent_login::directory::LoginDirectory::beside(
        &state.path().join("runner-state.json"),
    );
    let token = write_claude_code_token(&directory);
    keep_agent_logins_in(&mut fixture.manager, directory);
    (state, token)
}

/// Writes `KEPT_CLAUDE_CODE_TOKEN` as the Claude Code login `directory`, which does not exist
/// yet, holds, with no readiness record naming it; answers the token file.
fn write_claude_code_token(directory: &crate::agent_login::directory::LoginDirectory) -> PathBuf {
    use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};

    fs::DirBuilder::new()
        .mode(0o700)
        .create(directory.path())
        .unwrap();
    let token = directory.path().join("claude-code.token");
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&token)
        .unwrap()
        .write_all(KEPT_CLAUDE_CODE_TOKEN.as_bytes())
        .unwrap();
    token
}

/// Starts the fixture's run, lets `change` act on the agent-login directory while the run
/// waits for an answer, then answers it and waits for the run to end.
async fn answer_after(fixture: &mut Fixture, change: impl FnOnce()) {
    start(fixture).await;
    wait_for_waiting(fixture).await;
    change();
    send_control(
        fixture,
        CONTROL_ID,
        json!({
            "kind": "answer",
            "wait": {"kind": "answer", "since": WAIT_SINCE},
            "answers": [{"question": "scope", "text": "Only the API."}],
        }),
    );
    finished_reports(&mut fixture.manager).await;
    assert_eq!(resumes(&fixture.log), 1);
}

#[tokio::test]
async fn a_stored_claude_code_token_is_absent_from_the_workflow_runtime() {
    let mut fixture = control_wait_fixture("answer", &[]);
    let (_state, token) = keep_claude_code_token(&mut fixture);

    answer_after(&mut fixture, || {
        fs::write(&token, "synthetic-replacement-token").unwrap()
    })
    .await;

    for log in ["create.env", "resume.env"] {
        assert!(
            logged_lines(&fixture.log, log)
                .iter()
                .all(|line| !line.starts_with("CLAUDE_CODE_OAUTH_TOKEN="))
        );
    }
}

// The runtime that creates the run is
// offered the admission's issued GitHub token and its file over the service's own token,
// and the service's GitLab values after Cloud refuses that grant.
#[tokio::test]
async fn issued_grant_token_reaches_the_runtime_that_creates_the_run() {
    use crate::control_protocol::AgentLoginProvider;
    use crate::service::test_support::fake_grant_token;

    let service = [
        ("GH_TOKEN", "service-github-token"),
        ("GITLAB_TOKEN", "service-gitlab-token"),
        ("GITLAB_TOKEN_FILE", "/service/gitlab-token"),
    ];
    let mut fixture = fixture_with(TREE_DIGEST, "exited", "\"planned\"", &service);
    let issued = issue_github_token(&mut fixture, &service);

    execute(&mut fixture).await;

    let environment = logged_lines(&fixture.log, "create.env");
    let token = fake_grant_token(AgentLoginProvider::Github, 3);
    assert!(environment.contains(&format!("GH_TOKEN={token}")));
    assert!(environment.contains(&format!("GH_TOKEN_FILE={}", issued.file.display())));
    for (name, value) in &service[1..] {
        assert!(
            environment.contains(&format!("{name}={value}")),
            "create.env lacks {name}"
        );
    }
    assert!(
        issued
            .cloud
            .grant_requests()
            .iter()
            .any(|request| request.provider.agent_login_provider()
                == Some(AgentLoginProvider::Gitlab))
    );
}

const STEP_CREDENTIAL_TREE_FILES: &[TreeFile] = &[
    TreeFile {
        path: "workflow.yaml",
        bytes: br#"schemaVersion: 1
name: build
requires: {integrations: {github: {}}}
outcomes: [landed, failed]
steps:
  first:
    kind: workflow
    workflow: build.yaml
    on: {done: release, failed: exit.failed}
  release:
    kind: workflow
    workflow: release.yaml
    on: {done: second, failed: exit.failed}
  second:
    kind: workflow
    workflow: build.yaml
    on: {done: exit.landed, failed: exit.failed}
"#,
        executable: false,
    },
    TreeFile {
        path: "build.yaml",
        bytes: br#"schemaVersion: 1
outcomes: [done, failed]
outcome: {from: outputs.write.verdict, onFailure: failed}
steps:
  write:
    kind: cmd
    command:
      argv: [sh, -ec, 'test -z "${USEFUL_INTERNAL_STEP_CREDENTIALS_SOCKET+set}"; token=first-token; if test -f "$token"; then token=second-token; fi; printf "%s" "$GH_TOKEN" > "$token"; printf done > verdict']
    outputs:
      verdict: {kind: text, from: path, path: verdict}
"#,
        executable: false,
    },
    TreeFile {
        path: "release.yaml",
        bytes: br#"schemaVersion: 1
requires: {integrations: {github: {as: org}}}
outcomes: [done, failed]
outcome: {from: outputs.publish.verdict, onFailure: failed}
steps:
  publish:
    kind: cmd
    command: {argv: [sh, -ec, 'printf "%s" "$GH_TOKEN" > release-token; printf done > verdict']}
    outputs:
      verdict: {kind: text, from: path, path: verdict}
"#,
        executable: false,
    },
];

// SC-RUNNERCRED-18
#[tokio::test]
async fn a_tree_resolves_each_steps_github_side_and_picks_up_the_reconnected_member() {
    use crate::agent_login::cloud::{GrantTokenFailure, GrantTokenRefusal};
    use crate::control_protocol::AgentLoginProvider;
    use crate::service::test_support::{
        FAKE_INSTALLATION_ID, FakeGrantToken, fake_grant_token, with_watchdog,
    };
    use useful_execution::IntegrationAs;

    let github = AgentLoginProvider::Github;
    let mut fixture = fixture_sourced(
        TREE_DIGEST,
        "exited",
        "null",
        &[],
        None,
        tuned(super::command::SHORT_COMMAND_BOUND),
        fixture_source_broker,
        OfferedTree {
            files: STEP_CREDENTIAL_TREE_FILES,
            useful: |_| built_useful(),
        },
    );
    let tree = fixture.offer.execution_spec.workflow_tree.as_mut().unwrap();
    tree.digest = validated_digest(&built_useful(), STEP_CREDENTIAL_TREE_FILES);
    tree.bindings = json!({});
    tree.resolution = json!({});
    tree.stop_before = None;
    let issued = issue_github_token(&mut fixture, &[]);
    issued.cloud.answer_credential_picks(Ok(()));
    issued.cloud.answer_grant_token_at(
        github,
        IntegrationAs::Member,
        FakeGrantToken::Fail(GrantTokenFailure::Refused(
            GrantTokenRefusal::NeedsAttention,
        )),
    );
    issued.cloud.answer_grant_token_at(
        github,
        IntegrationAs::Org,
        FakeGrantToken::IssueFrom(FAKE_INSTALLATION_ID, 9),
    );
    let cloud = Arc::downgrade(&issued.cloud);
    let member_attempts = AtomicUsize::new(0);
    issued.cloud.on_grant_request(Box::new(move |request| {
        if request.provider.agent_login_provider() == Some(github)
            && request.side != IntegrationAs::Org
            && member_attempts.fetch_add(1, Ordering::Relaxed) == 2
        {
            cloud.upgrade().unwrap().answer_grant_token_at(
                github,
                IntegrationAs::Member,
                FakeGrantToken::Issue(3),
            );
        }
    }));

    assert_eq!(
        prepare_offered(&mut fixture.manager, &fixture.offer).await,
        None
    );
    let (workspace, _) = accepted_roots(&fixture.manager);
    start_offered(&mut fixture.manager, &fixture.offer).spawn();
    let reports = finished_reports(&mut fixture.manager).await;
    assert!(
        matches!(reports.last(), Some(ExecutionReport::TreeFinished { outcome, exit, .. })
            if outcome["outcome"] == "succeeded" && exit.chosen_outcome.as_deref() == Some("landed")),
        "{reports:#?}"
    );
    assert_eq!(
        fs::read_to_string(workspace.join("first-token")).unwrap(),
        fake_grant_token(github, 9)
    );
    assert_eq!(
        fs::read_to_string(workspace.join("release-token")).unwrap(),
        fake_grant_token(github, 9)
    );
    assert_eq!(
        fs::read_to_string(workspace.join("second-token")).unwrap(),
        fake_grant_token(github, 3)
    );
    let last_report = with_watchdog(issued.cloud.wait_for_credential_pick_report(|report| {
        report.picks.iter().any(|pick| pick.ordinal == 1)
    }))
    .await
    .expect("the runner reports the new build pick");
    let expected: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../../tests/fixtures/runner-credential-sources/v3/request.json",
    ))
    .unwrap();
    assert_eq!(
        serde_json::to_value(last_report.picks).unwrap(),
        serde_json::Value::Array(
            expected["picks"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|pick| pick["kind"] == "integration")
                .cloned()
                .collect()
        ),
    );
    let reports = issued.cloud.credential_pick_reports();
    for report in reports {
        let body = serde_json::to_string(&report.picks).unwrap();
        assert!(!body.contains(crate::service::FAKE_GRANT_TOKEN_SENTINEL));
    }
}

const CLAUDE_CODE_CREDENTIAL_TREE: &[TreeFile] = &[TreeFile {
    path: "workflow.yaml",
    bytes: br#"schemaVersion: 1
name: inspect
requires: {integrations: {claude_code: {as: any}}}
steps:
  inspect:
    kind: cmd
    command:
      argv:
        - sh
        - -ec
        - |
          printf '%s\n' "${ANTHROPIC_API_KEY-unset}" "${CLAUDE_CODE_OAUTH_TOKEN-unset}" \
            "${CLAUDE_CONFIG_DIR-unset}" > picked-credentials
          while test -f hold-for-pick; do sleep 0.05; done
"#,
    executable: false,
}];

fn claude_code_credential_tree() -> Fixture {
    let mut fixture = fixture_sourced(
        TREE_DIGEST,
        "exited",
        "null",
        &[],
        None,
        tuned(super::command::SHORT_COMMAND_BOUND),
        fixture_source_broker,
        OfferedTree {
            files: CLAUDE_CODE_CREDENTIAL_TREE,
            useful: |_| built_useful(),
        },
    );
    let tree = fixture.offer.execution_spec.workflow_tree.as_mut().unwrap();
    tree.digest = validated_digest(&built_useful(), CLAUDE_CODE_CREDENTIAL_TREE);
    tree.bindings = json!({});
    tree.resolution = json!({});
    tree.stop_before = None;
    fixture
}

async fn claude_code_step_workspace(fixture: &mut Fixture) -> PathBuf {
    assert_eq!(
        prepare_offered(&mut fixture.manager, &fixture.offer).await,
        None
    );
    let (workspace, _) = accepted_roots(&fixture.manager);
    workspace
}

async fn read_claude_code_step_credentials(fixture: &mut Fixture, workspace: &Path) -> String {
    let reports = finished_reports(&mut fixture.manager).await;
    assert!(
        matches!(reports.last(), Some(ExecutionReport::TreeFinished { outcome, .. })
            if outcome["outcome"] == "succeeded"),
        "{reports:#?}"
    );
    fs::read_to_string(workspace.join("picked-credentials")).unwrap()
}

// SC-AGENTCRED-1
#[tokio::test]
async fn a_tree_uses_and_reports_the_org_key_when_the_member_cannot_receive_one() {
    use crate::agent_login::cloud::{
        CredentialPickSource, GrantProvider, GrantTokenFailure, GrantTokenRefusal,
    };
    use crate::service::test_support::{
        FAKE_INTEGRATION_TOKEN_ID, FakeGrantToken, fake_grant_token, with_watchdog,
    };
    use useful_execution::IntegrationAs;

    let mut fixture = claude_code_credential_tree();
    let issued = issue_github_token(&mut fixture, &[]);
    let anthropic = GrantProvider::token_service("anthropic").unwrap();
    issued.cloud.answer_grant_token_at(
        anthropic.clone(),
        IntegrationAs::Member,
        FakeGrantToken::Fail(GrantTokenFailure::Refused(GrantTokenRefusal::Unauthorized)),
    );
    issued.cloud.answer_grant_token_at(
        anthropic.clone(),
        IntegrationAs::Org,
        FakeGrantToken::IssueIntegrationToken(2),
    );
    issued.cloud.answer_credential_picks(Ok(()));

    let workspace = claude_code_step_workspace(&mut fixture).await;
    // Keep the run alive until the asynchronous reporter submits its pick.
    let hold = workspace.join("hold-for-pick");
    fs::write(&hold, []).unwrap();
    start_offered(&mut fixture.manager, &fixture.offer).spawn();
    let report = with_watchdog(issued.cloud.wait_for_credential_pick_report(|report| {
        report
            .picks
            .iter()
            .any(|pick| pick.integration == "claude_code")
    }))
    .await;
    fs::remove_file(hold).unwrap();
    let credentials = read_claude_code_step_credentials(&mut fixture, &workspace).await;
    assert_eq!(
        credentials,
        format!("{}\nunset\nunset\n", fake_grant_token(anthropic, 2))
    );
    let report = report.expect("the runner reports the Claude Code pick");
    let pick = report
        .picks
        .iter()
        .find(|pick| pick.integration == "claude_code")
        .unwrap();
    assert_eq!(pick.requirement, Some(IntegrationAs::Any));
    assert_eq!(
        pick.source,
        CredentialPickSource::Token {
            credential_id: FAKE_INTEGRATION_TOKEN_ID.to_owned(),
        }
    );
}

// SC-AGENTCRED-2
#[tokio::test]
async fn a_tree_uses_the_claude_code_sign_in_without_asking_for_a_key() {
    use crate::agent_login::cloud::GrantProvider;
    use crate::service::test_support::FakeGrantToken;
    use useful_execution::IntegrationAs;

    let mut fixture = claude_code_credential_tree();
    let issued =
        crate::service::test_support::tree_fixture::issue_github_token_with_sign_in(&mut fixture);
    let sign_in = issued.install_sign_in(1);
    let anthropic = GrantProvider::token_service("anthropic").unwrap();
    issued.cloud.answer_grant_token_at(
        anthropic.clone(),
        IntegrationAs::Org,
        FakeGrantToken::IssueIntegrationToken(2),
    );
    issued.cloud.answer_credential_picks(Ok(()));

    let workspace = claude_code_step_workspace(&mut fixture).await;
    start_offered(&mut fixture.manager, &fixture.offer).spawn();
    let credentials = read_claude_code_step_credentials(&mut fixture, &workspace).await;
    assert_eq!(
        credentials,
        format!("unset\nunset\n{}\n", sign_in.display())
    );
    assert!(
        issued
            .cloud
            .grant_requests()
            .iter()
            .all(|request| request.provider != anthropic)
    );
}

/// Every name an assignment admitted in `cloud` blocks whatever it holds, each
/// with a value of the service's own.
const SERVICE_BLOCKED_VALUES: [(&str, &str); 22] = [
    ("GH_TOKEN", "service-value-of-gh-token"),
    ("GH_TOKEN_FILE", "/service/value-of-gh-token-file"),
    ("GITLAB_TOKEN", "service-value-of-gitlab-token"),
    ("GITLAB_TOKEN_FILE", "/service/value-of-gitlab-token-file"),
    (
        "USEFUL_LINEAR_ACCESS_TOKEN",
        "service-value-of-linear-token",
    ),
    (
        "USEFUL_LINEAR_ACCESS_TOKEN_FILE",
        "/service/value-of-linear-token-file",
    ),
    (
        "CLAUDE_CODE_OAUTH_TOKEN",
        "service-value-of-claude-code-token",
    ),
    ("CODEX_HOME", "/service/value-of-codex-home"),
    ("GITHUB_TOKEN", "service-value-of-github-token"),
    ("LINEAR_API_KEY", "service-value-of-linear-api-key"),
    (
        "GITHUB_PUBLISH_TOKEN_FILE",
        "/service/value-of-github-publish-token-file",
    ),
    ("UM_LINEAR_ACCESS_TOKEN", "service-value-of-um-linear-token"),
    (
        "UM_LINEAR_ACCESS_TOKEN_FILE",
        "/service/value-of-um-linear-token-file",
    ),
    ("ANTHROPIC_API_KEY", "service-value-of-anthropic-api-key"),
    ("OPENAI_API_KEY", "service-value-of-openai-api-key"),
    ("CLAUDE_CONFIG_DIR", "/service/value-of-claude-config-dir"),
    ("CLAUDE_CODE_USE_BEDROCK", "service-bedrock-selector"),
    ("CLAUDE_CODE_USE_MANTLE", "service-mantle-selector"),
    ("CLAUDE_CODE_USE_VERTEX", "service-vertex-selector"),
    ("CLAUDE_CODE_USE_FOUNDRY", "service-foundry-selector"),
    (
        "CLAUDE_CODE_USE_ANTHROPIC_AWS",
        "service-anthropic-aws-selector",
    ),
    (
        "CLAUDE_CODE_USE_ANTHROPIC_GOOGLE_CLOUD",
        "service-anthropic-google-cloud-selector",
    ),
];

/// Whether any of `lines` holds the service's value of a blocked name.
fn holds_a_service_blocked_value(lines: &[String]) -> bool {
    lines.iter().any(|line| {
        SERVICE_BLOCKED_VALUES
            .iter()
            .any(|(_, value)| line.contains(value))
    })
}

/// The service's values of the names Cloud's provider table lists for `example`, whose token
/// Cloud does not issue the run.
const SERVICE_CONFIGURED_PROVIDER_VALUES: [(&str, &str); 2] = [
    ("EXAMPLE_TOKEN", "service-value-of-example-token"),
    ("EXAMPLE_TOKEN_FILE", "/service/value-of-example-token-file"),
];

// the runtime that creates a run admitted in `cloud`
// is offered, under the blocked names, only the GitHub token Cloud issued and its file; the
// service's value of every blocked name is removed, both names of a row of Cloud's provider
// table among them although Cloud issued it no token, and every other name, `HOME` included, is
// as the service has it, a listed `HOME` and `USEFUL_HOME`, which no step receives by declaring
// them, included. With no mode, it keeps the service's values where Cloud issued nothing.
#[tokio::test]
async fn a_cloud_run_is_offered_only_what_cloud_issued_under_the_blocked_names() {
    use crate::agent_login::cloud::ListedProvider;
    use crate::control_protocol::{AgentLoginProvider, CredentialMode};
    use crate::service::test_support::fake_grant_token;

    let service: Vec<(&str, &str)> = SERVICE_BLOCKED_VALUES
        .into_iter()
        .chain(SERVICE_CONFIGURED_PROVIDER_VALUES)
        .chain([
            ("OTHER_NAME", "service-other-value"),
            ("MERGIFY_TOKEN", "service-value-of-mergify-token"),
            ("BUILDKITE_API_TOKEN", "service-value-of-buildkite-token"),
            ("CLOUDFLARE_API_TOKEN", "service-value-of-cloudflare-token"),
            ("HOME", "/service/home"),
        ])
        .collect();
    let row = |provider: &str, token: &str, token_file: &str| ListedProvider {
        provider: provider.to_owned(),
        token: token.to_owned(),
        token_file: token_file.to_owned(),
    };
    for mode in [Some(CredentialMode::Cloud), None] {
        let mut fixture = fixture_with(TREE_DIGEST, "exited", "\"planned\"", &service);
        fixture.offer.credential_mode = mode;
        let issued = issue_github_token(&mut fixture, &service);
        issued.cloud.answer_credential_providers(Ok(vec![
            row("github", "GH_TOKEN", "GH_TOKEN_FILE"),
            row("example", "EXAMPLE_TOKEN", "EXAMPLE_TOKEN_FILE"),
            row("homes", "HOME", "USEFUL_HOME"),
        ]));

        execute(&mut fixture).await;

        let environment = logged_lines(&fixture.log, "create.env");
        for name in [
            "OTHER_NAME",
            "HOME",
            "MERGIFY_TOKEN",
            "BUILDKITE_API_TOKEN",
            "CLOUDFLARE_API_TOKEN",
        ] {
            let (_, value) = service.iter().find(|(own, _)| *own == name).unwrap();
            assert!(
                environment.contains(&format!("{name}={value}")),
                "{mode:?}: create.env lacks {name}"
            );
        }
        let private_home = format!("/{}/private/home", fixture.offer.assignment_id);
        assert!(
            environment
                .iter()
                .any(|line| line.starts_with("USEFUL_HOME=") && line.ends_with(&private_home)),
            "{mode:?}: create.env lacks the run-scoped USEFUL_HOME"
        );
        if mode.is_none() {
            assert!(issued.cloud.credential_providers_requests().is_empty());
            for (name, value) in SERVICE_BLOCKED_VALUES
                .into_iter()
                .chain(SERVICE_CONFIGURED_PROVIDER_VALUES)
                .filter(|(name, _)| !matches!(*name, "GH_TOKEN" | "GH_TOKEN_FILE"))
            {
                assert!(
                    environment.contains(&format!("{name}={value}")),
                    "create.env lacks {name}"
                );
            }
            let token = fake_grant_token(AgentLoginProvider::Github, 3);
            assert!(environment.contains(&format!("GH_TOKEN={token}")));
            assert!(environment.contains(&format!("GH_TOKEN_FILE={}", issued.file.display())));
            continue;
        }
        assert!(
            issued
                .cloud
                .grant_requests()
                .iter()
                .all(|request| request.provider.cloud_id() != "example")
        );
        for (name, _) in SERVICE_CONFIGURED_PROVIDER_VALUES {
            assert!(
                environment
                    .iter()
                    .all(|line| !line.starts_with(&format!("{name}="))),
                "create.env holds {name}"
            );
        }
        let token = fake_grant_token(AgentLoginProvider::Github, 3);
        assert!(environment.contains(&format!("GH_TOKEN={token}")));
        assert!(environment.contains(&format!("GH_TOKEN_FILE={}", issued.file.display())));
        for (name, _) in SERVICE_BLOCKED_VALUES {
            if name == "GH_TOKEN" || name == "GH_TOKEN_FILE" {
                continue;
            }
            assert!(
                environment
                    .iter()
                    .all(|line| !line.starts_with(&format!("{name}="))),
                "create.env holds {name}"
            );
        }
        assert!(
            !holds_a_service_blocked_value(&environment),
            "{environment:#?}"
        );
    }
}

/// A root that forwards `GH_TOKEN` to its two commands.
const FORWARDING_TREE_FILES: &[TreeFile] = &[TreeFile {
    path: "workflow.yaml",
    bytes: br#"schemaVersion: 1
name: build
environmentPassthrough: [GH_TOKEN]
steps:
  build:
    kind: cmd
    command: {argv: [sh, -ec, 'printf "%s" "$GH_TOKEN" > github-token']}
  review:
    kind: cmd
    dependsOn: [build]
    command: {argv: [sh, -ec, 'printf "%s" "$GH_TOKEN" > review-token']}
"#,
    executable: false,
}];

/// A tree whose first command requires the member's Linear credential.
const LINEAR_MEMBER_TREE_FILES: &[TreeFile] = &[TreeFile {
    path: "workflow.yaml",
    bytes: br#"schemaVersion: 1
name: build
requires: {integrations: {linear: {as: member}}}
outcomes: [landed, failed]
outcome: {from: outputs.build.verdict, onFailure: failed}
steps:
  build:
    kind: cmd
    command: {argv: [sh, -ec, 'printf "%s" "$USEFUL_LINEAR_ACCESS_TOKEN" > linear-token; printf landed > verdict']}
    outputs:
      verdict: {kind: text, from: path, path: verdict}
"#,
    executable: false,
}];

/// The service's own value of `GH_TOKEN` in the credential check's fixtures.
const SERVICE_GH_TOKEN: &str = "service-value-of-gh-token";

/// One row of a list Cloud answers, `provider` with its two names.
fn listed_row(
    provider: &str,
    token: &str,
    token_file: &str,
) -> crate::agent_login::cloud::ListedProvider {
    crate::agent_login::cloud::ListedProvider {
        provider: provider.to_owned(),
        token: token.to_owned(),
        token_file: token_file.to_owned(),
    }
}

/// A `cloud` fixture on a service with its own `GH_TOKEN`, listing only GitHub and issuing
/// its token by default.
fn cloud_credential_fixture(
    tree: impl Into<OfferedTree>,
) -> (
    Fixture,
    crate::service::test_support::tree_fixture::IssuedGithubToken,
) {
    let service = [("GH_TOKEN", SERVICE_GH_TOKEN)];
    let mut fixture = fixture_sourced(
        TREE_DIGEST,
        "exited",
        "\"planned\"",
        &service,
        None,
        tuned(super::command::SHORT_COMMAND_BOUND),
        fixture_source_broker,
        tree,
    );
    fixture.offer.credential_mode = Some(crate::control_protocol::CredentialMode::Cloud);
    let issued = issue_github_token(&mut fixture, &service);
    let github = || listed_row("github", "GH_TOKEN", "GH_TOKEN_FILE");
    issued.cloud.answer_credential_providers(Ok(vec![github()]));
    issued.cloud.answer_grant_providers(Ok(vec![github()]));
    (fixture, issued)
}

fn cloud_credential_wait_fixture(
    files: &'static [TreeFile],
) -> (
    Fixture,
    crate::service::test_support::tree_fixture::IssuedGithubToken,
) {
    let (mut fixture, issued) = cloud_credential_fixture(OfferedTree {
        files,
        useful: |_| built_useful(),
    });
    let tree = fixture.offer.execution_spec.workflow_tree.as_mut().unwrap();
    tree.digest = validated_digest(&built_useful(), files);
    tree.bindings = json!({});
    tree.resolution = json!({});
    tree.stop_before = None;

    (fixture, issued)
}

async fn wait_for_missing_credential(fixture: &mut Fixture, provider: &str, repairers: &[&str]) {
    let expected = TreeProgressWaitCredential::new(vec![
        TreeProgressWaitCredentialRequirement::unmet(
            TreeProgressCredentialSubject::Provider(provider),
            "missing",
            repairers,
            None,
        )
        .unwrap(),
    ])
    .unwrap();
    wait_for_reports(&mut fixture.manager, |reports| {
        reports.iter().any(|report| {
            matches!(report, ExecutionReport::TreeProgress { progress, .. }
                if progress.wait.as_ref().is_some_and(|wait|
                    wait.kind == "credential"
                        && wait.step == [json!("build")]
                        && wait.credential.as_ref() == Some(&expected)))
        })
    })
    .await;
}

// SC-RUNNERCRED-16: a `cloud` run whose tree forwards `GH_TOKEN`, which calls for
// `github`, is started once Cloud issues the GitHub token, and `create` reads the issued token
// and not the service's.
#[tokio::test]
async fn a_cloud_run_whose_tree_calls_for_a_provider_it_holds_starts_with_what_cloud_issued() {
    use crate::control_protocol::AgentLoginProvider;
    use crate::service::test_support::fake_grant_token;

    let (mut fixture, issued) = cloud_credential_fixture(FORWARDING_TREE_FILES);

    let installation = "ghi_01k0z6r1w8f4jy2m7q9v3x5abc";
    issued.cloud.answer_grant_token(
        AgentLoginProvider::Github,
        crate::service::test_support::FakeGrantToken::IssueFrom(installation, 3),
    );
    execute(&mut fixture).await;

    let environment = logged_lines(&fixture.log, "create.env");
    let token = fake_grant_token(AgentLoginProvider::Github, 3);
    assert!(environment.contains(&format!("GH_TOKEN={token}")));
    assert!(!environment.contains(&format!("GH_TOKEN={SERVICE_GH_TOKEN}")));

    assert!(issued.cloud.credential_pick_reports().is_empty());
}

#[tokio::test]
async fn tree_progress_reports_every_credential_requirement() {
    use crate::agent_login::cloud::{GrantTokenFailure, GrantTokenRefusal};
    use crate::control_protocol::AgentLoginProvider;
    use crate::service::test_support::FakeGrantToken;
    use useful_execution::IntegrationAs;

    let (mut fixture, issued) = cloud_credential_wait_fixture(&[TreeFile {
        path: "workflow.yaml",
        bytes: br#"schemaVersion: 1
name: build
requires:
  integrations: {github: {as: org}, linear: {as: member}}
  secrets: {DEPLOY_KEY: {as: org}}
steps:
  build:
    kind: cmd
    command: {argv: ["true"]}
"#,
        executable: false,
    }]);
    issued.cloud.answer_grant_token_at(
        AgentLoginProvider::Github,
        IntegrationAs::Org,
        FakeGrantToken::Fail(GrantTokenFailure::Refused(GrantTokenRefusal::Revoked)),
    );
    issued.cloud.answer_grant_token_at(
        AgentLoginProvider::Linear,
        IntegrationAs::Member,
        FakeGrantToken::Issue(3),
    );
    assert_eq!(
        prepare_offered(&mut fixture.manager, &fixture.offer).await,
        None
    );
    start_offered(&mut fixture.manager, &fixture.offer).spawn();
    wait_for_reports(&mut fixture.manager, |reports| {
        reports.iter().any(|report| {
            matches!(report, ExecutionReport::TreeProgress { progress, .. }
                if progress.wait.as_ref().is_some_and(|wait| wait.kind == "credential"))
                || report.is_terminal()
        })
    })
    .await;
    let reports = queued_assignment_reports(&mut fixture.manager, &fixture.offer.assignment_id);
    let (wait, _) = reported_waits(&reports, &fixture.offer)
        .into_iter()
        .find(|(wait, _)| wait["kind"] == "credential")
        .expect("credential wait reported");
    assert_eq!(
        wait["credential"],
        json!({"requirements": [
            {"provider": "github", "met": false, "reason": "missing", "repairers": ["org"]},
            {"provider": "linear", "met": true},
            {"secret": "DEPLOY_KEY", "met": false, "reason": "missing", "repairers": ["org"]},
        ]}),
    );
}

#[tokio::test]
async fn cloud_mode_waits_for_a_revoked_github_credential_even_when_the_host_has_a_token() {
    use crate::agent_login::cloud::{GrantTokenFailure, GrantTokenRefusal};
    use crate::control_protocol::AgentLoginProvider;
    use crate::service::test_support::FakeGrantToken;

    let (mut fixture, issued) = cloud_credential_wait_fixture(FORWARDING_TREE_FILES);
    issued.cloud.answer_grant_token(
        AgentLoginProvider::Github,
        FakeGrantToken::Fail(GrantTokenFailure::Refused(GrantTokenRefusal::Revoked)),
    );
    assert_eq!(
        prepare_offered(&mut fixture.manager, &fixture.offer).await,
        None
    );
    let (workspace, private) = accepted_roots(&fixture.manager);
    start_offered(&mut fixture.manager, &fixture.offer).spawn();
    wait_for_missing_credential(&mut fixture, "github", &["member", "org"]).await;
    assert!(!workspace.join("github-token").exists());
    assert!(!workspace.join("review-token").exists());
    // The waiting attempt reads back although `review` depends on the step that never started.
    let only = |directory: PathBuf, prefix: &str| {
        let entries: Vec<PathBuf> = fs::read_dir(directory)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| {
                path.file_name()
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .starts_with(prefix)
            })
            .collect();
        let [entry] = <[PathBuf; 1]>::try_from(entries).unwrap();
        entry
    };
    let run = only(
        only(private.join("home/workflows"), "def_").join("runs"),
        "run_",
    );
    let waiting = useful_execution::load_local_archived_attempt(&run, None)
        .unwrap_or_else(|error| panic!("the waiting attempt is unreadable: {error:?}"));
    assert!(waiting.wait.is_some());
    cancel_assignment(&mut fixture);
    finished_reports(&mut fixture.manager).await;
}

// SC-RUNNERCRED-17
#[tokio::test]
async fn a_cloud_run_waits_at_the_first_command_for_its_members_linear_credential() {
    use std::sync::atomic::AtomicBool;

    use crate::agent_login::cloud::{GrantTokenFailure, GrantTokenRefusal};
    use crate::control_protocol::AgentLoginProvider;
    use crate::service::test_support::{FakeGrantToken, fake_grant_token};
    use useful_execution::IntegrationAs;

    let linear = AgentLoginProvider::Linear;
    let (mut fixture, issued) = cloud_credential_wait_fixture(LINEAR_MEMBER_TREE_FILES);
    issued.cloud.answer_grant_token_at(
        linear,
        IntegrationAs::Member,
        FakeGrantToken::Fail(GrantTokenFailure::Refused(GrantTokenRefusal::Unauthorized)),
    );
    let connected = Arc::new(AtomicBool::new(false));
    let member_connected = Arc::clone(&connected);
    let cloud = Arc::downgrade(&issued.cloud);
    issued.cloud.on_grant_request(Box::new(move |request| {
        if request.provider.agent_login_provider() == Some(linear)
            && request.side == IntegrationAs::Member
            && member_connected.load(Ordering::Acquire)
        {
            cloud.upgrade().unwrap().answer_grant_token_at(
                linear,
                IntegrationAs::Member,
                FakeGrantToken::Issue(3),
            );
        }
    }));

    assert_eq!(
        prepare_offered(&mut fixture.manager, &fixture.offer).await,
        None
    );
    let (workspace, _) = accepted_roots(&fixture.manager);
    let written = workspace.join("linear-token");
    start_offered(&mut fixture.manager, &fixture.offer).spawn();
    wait_for_missing_credential(&mut fixture, "linear", &["member"]).await;
    assert!(!written.exists());

    connected.store(true, Ordering::Release);
    let reports = finished_reports(&mut fixture.manager).await;
    assert_eq!(
        fs::read_to_string(written).unwrap(),
        fake_grant_token(linear, 3)
    );
    assert!(
        matches!(reports.last(), Some(ExecutionReport::TreeFinished { outcome, exit, .. })
            if outcome["outcome"] == "succeeded" && exit.chosen_outcome.as_deref() == Some("landed")),
        "{reports:#?}"
    );
}

// SC-RUNNERCRED-19
#[tokio::test]
async fn a_cloud_run_with_no_member_fails_at_the_first_command_needing_a_members_linear_credential()
{
    use crate::agent_login::cloud::{GrantTokenFailure, GrantTokenRefusal};
    use crate::control_protocol::AgentLoginProvider;
    use crate::service::test_support::FakeGrantToken;
    use useful_execution::IntegrationAs;

    let (mut fixture, issued) = cloud_credential_wait_fixture(LINEAR_MEMBER_TREE_FILES);
    issued.cloud.answer_grant_token_at(
        AgentLoginProvider::Linear,
        IntegrationAs::Member,
        FakeGrantToken::Fail(GrantTokenFailure::Refused(GrantTokenRefusal::NoMember)),
    );
    assert_eq!(
        prepare_offered(&mut fixture.manager, &fixture.offer).await,
        None
    );
    let (workspace, _) = accepted_roots(&fixture.manager);
    start_offered(&mut fixture.manager, &fixture.offer).spawn();
    wait_for_reports(&mut fixture.manager, |reports| {
        assert!(!reports.iter().any(|report| {
            matches!(report, ExecutionReport::TreeProgress { progress, .. }
                if progress.wait.as_ref().is_some_and(|wait| wait.kind == "credential"))
        }));
        matches!(reports.last(), Some(ExecutionReport::TreeFinished { .. }))
    })
    .await;
    let reports = finished_reports(&mut fixture.manager).await;
    let Some(ExecutionReport::TreeFinished {
        outcome,
        diagnostic,
        ..
    }) = reports.last()
    else {
        panic!("expected a tree finish: {reports:#?}");
    };
    assert_eq!(outcome["outcome"], "failed");
    assert_eq!(
        outcome["primaryIssue"]["detail"]["code"],
        "credential_unavailable"
    );
    assert_eq!(
        *diagnostic,
        Some(json!({"credentialProvider": "linear", "credentialCause": "no_member"}))
    );
    assert!(!workspace.join("linear-token").exists());
}

// A Cloud-mode run gets no legacy or host token on its first command or
// when it resumes with a freshly built environment.
#[tokio::test]
async fn a_cloud_run_receives_no_legacy_token_at_any_runtime_command() {
    use crate::control_protocol::CredentialMode;

    let service = [
        (
            "CLAUDE_CODE_OAUTH_TOKEN",
            "service-value-of-claude-code-token",
        ),
        ("HOME", "/service/home"),
    ];
    let mut fixture = control_wait_fixture("answer", &service);
    fixture.offer.credential_mode = Some(CredentialMode::Cloud);
    let issued = issue_github_token(&mut fixture, &service);
    issued.cloud.answer_credential_providers(Ok(Vec::new()));

    answer_after(&mut fixture, || {}).await;

    for log in ["create.env", "resume.env"] {
        let environment = logged_lines(&fixture.log, log);
        assert!(
            !environment
                .iter()
                .any(|line| line.starts_with("CLAUDE_CODE_OAUTH_TOKEN=")),
            "{log}"
        );
        assert!(!holds_a_service_blocked_value(&environment), "{log}");
    }
}

// each command of a run admitted in `cloud`, the `resume` after a wait among
// them, is told the runner's credential mode in place of the service's own value of its
// variable; one admitted with no mode or in `host` is told nothing, and the service's value
// does not reach it either.
#[tokio::test]
async fn only_a_cloud_run_is_told_its_credential_mode_at_each_command() {
    use crate::control_protocol::CredentialMode;
    use useful_execution::USEFUL_RUNNER_CREDENTIAL_MODE;

    let service = [(
        USEFUL_RUNNER_CREDENTIAL_MODE,
        "service-value-of-credential-mode",
    )];
    for mode in [
        Some(CredentialMode::Cloud),
        None,
        Some(CredentialMode::Host),
    ] {
        let mut fixture = control_wait_fixture("answer", &service);
        fixture.offer.credential_mode = mode;
        let issued = issue_github_token(&mut fixture, &service);
        issued.cloud.answer_credential_providers(Ok(Vec::new()));

        answer_after(&mut fixture, || {}).await;

        let told: &[String] = if mode == Some(CredentialMode::Cloud) {
            &[format!("{USEFUL_RUNNER_CREDENTIAL_MODE}=cloud")]
        } else {
            &[]
        };
        for log in ["create.env", "resume.env"] {
            let lines: Vec<String> = logged_lines(&fixture.log, log)
                .into_iter()
                .filter(|line| line.starts_with(&format!("{USEFUL_RUNNER_CREDENTIAL_MODE}=")))
                .collect();
            assert_eq!(lines, told, "{mode:?}: {log}");
        }
    }
}

// a command started after the run waited is offered the agent
// logins as the runner holds them then, but the grant token variable keeps the admission's
// value while its file variable names the same, current file.
#[tokio::test]
async fn a_resumed_run_keeps_the_admissions_grant_token_variable() {
    use crate::control_protocol::AgentLoginProvider;
    use crate::service::test_support::fake_grant_token;

    let mut fixture = control_wait_fixture("answer", &[]);
    let issued = issue_github_token(&mut fixture, &[]);
    let admitted = fake_grant_token(AgentLoginProvider::Github, 3);
    let current = fake_grant_token(AgentLoginProvider::Github, 4);

    answer_after(&mut fixture, || fs::write(&issued.file, &current).unwrap()).await;

    let resumed = logged_lines(&fixture.log, "resume.env");
    assert!(resumed.contains(&format!("GH_TOKEN={admitted}")));
    assert!(resumed.contains(&format!("GH_TOKEN_FILE={}", issued.file.display())));
    assert!(!resumed.contains(&format!("GH_TOKEN={current}")));
}

#[tokio::test]
async fn a_run_resumed_by_an_answer_reads_working_until_it_returns_to_the_wait() {
    let mut fixture = control_wait_fixture("answer", &[]);
    reads_working_until_the_resume_returns_to_the_wait(&mut fixture, |fixture| {
        send_control(
            fixture,
            CONTROL_ID,
            json!({
                "kind": "answer",
                "wait": {"kind": "answer", "since": WAIT_SINCE},
                "answers": [{"question": "scope", "text": "Only the API."}],
            }),
        );
    })
    .await;
}

#[tokio::test]
async fn a_run_resumed_by_a_cloud_event_reads_working_until_it_returns_to_the_wait() {
    let mut fixture = cloud_wait_fixture();
    reads_working_until_the_resume_returns_to_the_wait(&mut fixture, |fixture| {
        let event = wait_event(&fixture.offer, &format!("external@{WAIT_SINCE}"));
        fixture.manager.handle_run_wait_event(event).unwrap();
    })
    .await;
}

/// Resumes the fixture's waiting run with `resume` while the command that follows is held
/// at the gate and then leaves the wait in place: the run reads working beside the
/// command, and waiting again once the command has exited.
async fn reads_working_until_the_resume_returns_to_the_wait(
    fixture: &mut Fixture,
    resume: impl FnOnce(&mut Fixture),
) {
    use crate::service::test_support::with_watchdog;

    let gate = fixture.log.join("gate");
    fs::write(&gate, b"").unwrap();
    fs::write(fixture.log.join("answer"), b"gated").unwrap();
    start(fixture).await;
    wait_for_waiting(fixture).await;
    resume(fixture);
    with_watchdog(poll_resumes_while(&fixture.log, |resumed| resumed != 1))
        .await
        .expect("the run was not resumed");

    // The command leaves the old wait in the record read beside it.
    crate::service::Sleeper::sleep(&crate::service::TokioSleeper, Duration::from_millis(100)).await;
    assert!(!fixture.manager.held_runs().none_working());

    fs::remove_file(gate).unwrap();
    wait_for_record_condition(|| fixture.manager.held_runs().none_working()).await;
    cancel_assignment(fixture);
    finished_reports(&mut fixture.manager).await;
}

#[tokio::test]
async fn a_retry_reads_working_until_its_refusal_returns_the_run_to_the_wait() {
    use crate::service::test_support::with_watchdog;

    let mut fixture = control_wait_fixture("repair", &[]);
    fs::write(fixture.log.join("answer"), b"stall").unwrap();
    start(&mut fixture).await;
    wait_for_waiting(&mut fixture).await;
    send_control(&mut fixture, CONTROL_ID, resolving("retry", "repair"));
    with_watchdog(poll_resumes_while(&fixture.log, |resumed| resumed != 1))
        .await
        .expect("the retry did not resume the run");
    assert!(!fixture.manager.held_runs().none_working());

    fs::write(fixture.log.join("cancelled"), b"").unwrap();
    wait_for_reports(&mut fixture.manager, |reports| {
        !control_applications(reports).is_empty()
    })
    .await;
    wait_for_record_condition(|| fixture.manager.held_runs().none_working()).await;
    cancel_assignment(&mut fixture);
    let reports = finished_reports(&mut fixture.manager).await;
    assert_eq!(
        control_applications(&reports),
        [RunControlApplication {
            control_id: CONTROL_ID.to_owned(),
            outcome: RunControlOutcome::Refused {
                code: "control_command_failed".to_owned(),
            },
        }]
    );
}

#[tokio::test]
async fn a_command_asked_for_while_the_fence_is_held_starts_after_it() {
    let mut fixture = fixture(TREE_DIGEST, "exited", "\"planned\"");
    let hold = fixture.manager.command_fence().try_hold().unwrap();
    let work = fixture._temporary.path().join("work");
    let held = async {
        // The log is opened only once a command has passed the fence.
        crate::service::test_support::with_watchdog(async {
            while !hold.wanted() && files_named(&work, "tree-run.log").is_empty() {
                crate::service::Sleeper::sleep(
                    &crate::service::TokioSleeper,
                    Duration::from_millis(10),
                )
                .await;
            }
        })
        .await
        .expect("no command asked for the fence");
        // A command that did not wait would start in this time.
        crate::service::Sleeper::sleep(&crate::service::TokioSleeper, Duration::from_millis(100))
            .await;
        let logs = files_named(&work, "tree-run.log");
        let wanted = hold.wanted();
        drop(hold);
        (logs, wanted)
    };
    let (declined, (logs, wanted)) =
        tokio::join!(prepare_offered(&mut fixture.manager, &fixture.offer), held);
    assert_eq!(logs, Vec::<PathBuf>::new());
    assert!(wanted);
    assert_eq!(declined, None);

    start_offered(&mut fixture.manager, &fixture.offer).spawn();
    let reports = finished_reports(&mut fixture.manager).await;
    assert_eq!(terminal_count(&reports), 1);
}

/// Every file named `name` under `root`, following no link.
fn files_named(root: &Path, name: &str) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut directories = vec![root.to_owned()];
    while let Some(directory) = directories.pop() {
        let Ok(entries) = fs::read_dir(&directory) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            match entry.file_type() {
                Ok(kind) if kind.is_dir() => directories.push(path),
                _ if entry.file_name() == name => found.push(path),
                _ => {}
            }
        }
    }
    found
}

// Evaluating an external wait keeps the run waiting while the command is in flight.
#[tokio::test]
async fn an_external_wait_stays_waiting_during_its_evaluation() {
    let mut fixture = fixture_with(
        TREE_DIGEST,
        "waiting",
        "null",
        &[
            ("TREE_TEST_WAIT_KIND", "external"),
            ("TREE_TEST_WAIT_SOURCE", "github"),
            ("TREE_TEST_RESUMES", "gated continue"),
        ],
    );
    // The first `resume` is held until the test removes the gate; the second lands the run.
    fs::write(fixture.log.join("gate"), b"").unwrap();
    fs::write(fixture.log.join("proceed"), b"").unwrap();
    start(&mut fixture).await;
    wait_for_waiting(&mut fixture).await;
    crate::service::test_support::with_watchdog(poll_resumes_while(&fixture.log, |resumed| {
        resumed == 0
    }))
    .await
    .expect("the held wait was not evaluated");

    let held = fixture.manager.held_runs();
    assert!(held.none_working());

    fs::remove_file(fixture.log.join("gate")).unwrap();
    let reports = finished_reports(&mut fixture.manager).await;
    assert_eq!(terminal_count(&reports), 1);
}

/// The activity of the fixture's one tree run, which waits.
fn waiting_activity(fixture: &mut Fixture) -> Arc<super::RunActivity> {
    match fixture.manager.held_runs() {
        super::HeldRuns::Waiting(activities) if activities.len() == 1 => Arc::clone(&activities[0]),
        _ => panic!("the fixture's run does not wait alone"),
    }
}

/// The fixture's run directory, under the `useful` home its `create` ran with.
fn fixture_run_directory(log: &Path) -> PathBuf {
    logged_lines(log, "create.env")
        .into_iter()
        .find_map(|line| line.strip_prefix("USEFUL_HOME=").map(PathBuf::from))
        .unwrap()
        .join("workflows/def_01k0z6r1w8f4jy2m7q9v3x5loc/runs/run_01k0z6r1w8f4jy2m7q9v3x5loc")
}

/// A position or wait step part: a step ID.
fn named(step: &str) -> StepPathPart {
    StepPathPart::Name(step.to_owned())
}

/// A step running now as the overview lists it, under the child run path `run` of
/// `(step, item, ordinal)` levels.
fn running_step(
    run: &[(&str, Option<u64>, u64)],
    attempt: u64,
    step: &str,
    state: LiveStepState,
) -> OverviewRunningStep {
    OverviewRunningStep {
        run: run
            .iter()
            .map(|(step, item, ordinal)| OverviewRunElement {
                step: (*step).to_owned(),
                item: *item,
                ordinal: *ordinal,
            })
            .collect(),
        run_attempt: attempt,
        step: step.to_owned(),
        state: OpenWord::Known(state),
    }
}

// Once the run waits, its activity holds the loop's read of the record and its wait, a
// fan-out element of the position as its number, and the read changes nothing the activity
// answers.
#[tokio::test]
async fn a_waiting_runs_activity_holds_the_loops_read_of_its_records() {
    let position = json!(["outer", { "item": 2 }, "ask"]).to_string();
    let mut fixture = control_wait_fixture("answer", &[("TREE_TEST_POSITION", position.as_str())]);
    start(&mut fixture).await;
    wait_for_waiting(&mut fixture).await;

    let activity = waiting_activity(&mut fixture);
    let nested = vec![named("outer"), StepPathPart::Number(2), named("ask")];
    assert_eq!(
        activity.last_read(),
        Some(RunRead {
            position: nested.clone(),
            // The fixture's `run.json` names no subject.
            subject: None,
            wait: Some(OverviewWait {
                kind: "answer".to_owned(),
                since: Some("2026-07-23T00:00:05Z".to_owned()),
                step: nested,
            }),
            running_steps: Vec::new(),
            running_steps_omitted: 0,
        })
    );
    assert!(activity.is_waiting());
}

// While the evaluation of a held wait is in flight, the loop's read beside it reaches the
// run's activity: the subject the run's record names and the step running now. Once the
// loop has ended the read holds no wait and no step, as the run has no process.
#[tokio::test]
async fn the_read_beside_a_command_in_flight_lists_the_steps_running_now() {
    let mut fixture = fixture_with(
        TREE_DIGEST,
        "waiting",
        "null",
        &[
            ("TREE_TEST_WAIT_KIND", "external"),
            ("TREE_TEST_WAIT_SOURCE", "github"),
            ("TREE_TEST_RESUMES", "gated continue"),
        ],
    );
    // The first `resume` is held until the test removes the gate; the second lands the run.
    fs::write(fixture.log.join("gate"), b"").unwrap();
    fs::write(fixture.log.join("proceed"), b"").unwrap();
    stage_state(
        &fixture.log,
        "create",
        "",
        &[(1, vec![step("merge", "running"), step("finish", "pending")])],
    );
    start(&mut fixture).await;
    wait_for_waiting(&mut fixture).await;
    let activity = waiting_activity(&mut fixture);
    let log = fixture.log.clone();
    let read = crate::service::test_support::with_watchdog(async {
        while resumes(&log) == 0 {
            crate::service::Sleeper::sleep(
                &crate::service::TokioSleeper,
                Duration::from_millis(10),
            )
            .await;
        }
        // The record names the run's subject, replaced whole as the runtime writes it.
        let run = fixture_run_directory(&log);
        fs::write(
            run.join("run.json.next"),
            b"{\"state\":\"waiting\",\"outcome\":null,\"attempts\":1,\"position\":[\"merge\"],\"subject\":\"AUTO-751\"}\n",
        )
        .unwrap();
        fs::rename(run.join("run.json.next"), run.join("run.json")).unwrap();
        loop {
            if let Some(read) = activity.last_read()
                && read.subject.is_some()
            {
                return read;
            }
            crate::service::Sleeper::sleep(
                &crate::service::TokioSleeper,
                Duration::from_millis(10),
            )
            .await;
        }
    })
    .await
    .expect("the read beside the held wait's evaluation did not reach the activity");

    // The gate still holds the first `resume`.
    assert_eq!(resumes(&fixture.log), 1);
    assert_eq!(
        read,
        RunRead {
            position: vec![named("merge")],
            subject: Some("AUTO-751".to_owned()),
            wait: Some(OverviewWait {
                kind: "external".to_owned(),
                since: Some("2026-07-23T00:00:05Z".to_owned()),
                step: vec![named("merge")],
            }),
            running_steps: vec![running_step(&[], 1, "merge", LiveStepState::Running)],
            running_steps_omitted: 0,
        }
    );

    fs::remove_file(fixture.log.join("gate")).unwrap();
    let reports = finished_reports(&mut fixture.manager).await;
    assert_eq!(terminal_count(&reports), 1);
    let ended = activity.last_read().unwrap();
    assert_eq!((ended.wait, ended.running_steps), (None, Vec::new()));
}

/// The fixture's run log: `tree-run.log` in the private directory whose home its `create`
/// ran with.
fn fixture_run_log(log: &Path) -> PathBuf {
    logged_lines(log, "create.env")
        .into_iter()
        .find_map(|line| line.strip_prefix("USEFUL_HOME=").map(PathBuf::from))
        .unwrap()
        .with_file_name("tree-run.log")
}

// A running tree run publishes where its log is before its loop's first command returns, and
// no run directory; once the run waits, its activity, and the manager's read of the
// assignment, answer the run directory its `create` made and the `tree-run.log` under the
// assignment's private directory.
#[tokio::test]
async fn a_running_tree_run_publishes_its_log_and_then_its_run_directory() {
    let mut fixture = control_wait_fixture("answer", &[]);
    start(&mut fixture).await;
    let assignment_id = fixture.offer.assignment_id.clone();
    // The run's job is spawned on this thread and not yet polled, so its loop's first command
    // has not returned.
    let before = fixture.manager.read_assignment(&assignment_id).unwrap();
    assert_eq!(before.paths.directory, None);
    assert!(!fixture.log.join("create.env").exists());

    wait_for_waiting(&mut fixture).await;
    let published = RunPaths {
        directory: Some(fixture_run_directory(&fixture.log)),
        log: Some(fixture_run_log(&fixture.log)),
    };
    assert_eq!(before.paths.log, published.log);
    assert_eq!(waiting_activity(&mut fixture).paths(), published);
    assert_eq!(
        fixture
            .manager
            .read_assignment(&assignment_id)
            .unwrap()
            .paths,
        published
    );
}

// A tree run's runtime admits its steps itself, so it receives the daemon's own values of
// the grant token names, which a step that declares one then receives.
#[tokio::test]
async fn runtime_receives_the_daemon_grant_token_names() {
    const GRANT_TOKEN_NAMES: [&str; 3] = [
        "GH_TOKEN",
        "USEFUL_LINEAR_ACCESS_TOKEN",
        "USEFUL_LINEAR_ACCESS_TOKEN_FILE",
    ];
    let variables = GRANT_TOKEN_NAMES.map(|name| (name, "daemon-host"));
    let mut fixture = fixture_with(TREE_DIGEST, "exited", "\"planned\"", &variables);

    execute(&mut fixture).await;

    for log in ["publish.env", "create.env"] {
        let environment = logged_lines(&fixture.log, log);
        assert!(environment.contains(&"GITHUB_TOKEN=daemon-github-token".to_owned()));
        for name in GRANT_TOKEN_NAMES {
            assert!(
                environment.contains(&format!("{name}=daemon-host")),
                "{log} lacks {name}"
            );
        }
    }
}

#[tokio::test]
async fn published_digest_other_than_the_spec_declines_the_assignment() {
    let other = "sha256:0000000000000000000000000000000000000000000000000000000000000000";
    let mut fixture = fixture(other, "exited", "\"planned\"");
    let decline = prepare_offered(&mut fixture.manager, &fixture.offer).await;
    assert_eq!(
        decline,
        Some(
            AssignmentDecline::ExecutionSpecInvalid(
                ExecutionSpecInvalidReason::WorkflowSourceDigestMismatch
            )
            .diagnosed("workflow_tree_publication", "workflow_tree_digest_mismatch")
        )
    );
    assert!(!fixture.log.join("create.args").exists());
}

/// The digest, `sha256:<hex>`, that `useful`'s `workflow validate` reports for `files`.
fn validated_digest(useful: &Path, files: &[TreeFile]) -> String {
    let tree = tempfile::tempdir().unwrap();
    for file in files {
        let path = tree.path().join(file.path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, file.bytes).unwrap();
        if file.executable {
            fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        }
    }
    let output = std::process::Command::new(useful)
        .args(["workflow", "validate"])
        .arg(tree.path())
        .arg("--json")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    format!("sha256:{}", report["digest"]["value"].as_str().unwrap())
}

// A run's offer carries no `definition` binding, and the runner's own `useful` publishes
// a tree whose root declares one, required, without it.
#[tokio::test]
async fn a_tree_whose_definition_binding_the_offer_omits_is_published_by_the_built_useful() {
    let digest = validated_digest(&built_useful(), DEFINITION_BOUND_TREE_FILES);
    let mut fixture = fixture_sourced(
        TREE_DIGEST,
        "exited",
        "\"planned\"",
        &[],
        None,
        tuned(super::command::SHORT_COMMAND_BOUND),
        fixture_source_broker,
        OfferedTree {
            files: DEFINITION_BOUND_TREE_FILES,
            useful: |_| built_useful(),
        },
    );
    let tree = fixture.offer.execution_spec.workflow_tree.as_mut().unwrap();
    tree.digest = digest;
    tree.bindings = json!({});
    tree.resolution = json!({});

    assert_eq!(
        prepare_offered(&mut fixture.manager, &fixture.offer).await,
        None
    );

    let (_, private) = accepted_roots(&fixture.manager);
    let definition = super::command::only_entry(&private.join("home/workflows")).unwrap();
    let revision = super::command::only_entry(&definition.join("revisions")).unwrap();
    let bindings: Value =
        serde_json::from_slice(&fs::read(revision.join("bindings.json")).unwrap()).unwrap();
    assert!(bindings.get("verify").is_none(), "{bindings}");
}

/// The report a publish that refuses the tree prints, of `outcome` and `diagnostics`.
fn publish_report(outcome: &str, diagnostics: Value) -> String {
    serde_json::to_string_pretty(&json!({
        "schemaVersion": 1,
        "command": "useful workflow definition publish",
        "outcome": outcome,
        "diagnostics": diagnostics,
    }))
    .unwrap()
}

/// The decline of a publication the runner's `useful` refused, carrying `facts`.
fn refused_publication(facts: Option<ValidationFacts>) -> AssignmentDecline {
    AssignmentDecline::ExecutionSpecInvalid(ExecutionSpecInvalidReason::WorkflowSourceInvalid)
        .diagnosed(
            "workflow_tree_publication",
            "workflow_tree_publication_refused",
        )
        .with_validation_facts(facts)
}

/// Offers `TREE_FILES` to a runner whose `useful` prints `report` and exits 1 when publishing,
/// asserting that the publish ran and no `create` did, and answers the decline.
async fn decline_of_refused_publication(report: &str) -> Option<AssignmentDecline> {
    let mut fixture = fixture_with(
        TREE_DIGEST,
        "exited",
        "\"planned\"",
        &[("TREE_TEST_PUBLISH_REPORT", report)],
    );
    let decline = prepare_offered(&mut fixture.manager, &fixture.offer).await;
    assert!(fixture.log.join("publish.args").exists());
    assert!(!fixture.log.join("create.args").exists());
    decline
}

/// The report of a publish that refuses `TREE_FILES` for nesting a child workflow at the
/// step `parts` of `workflow.yaml`.
fn nested_child_report() -> String {
    publish_report(
        "invalid",
        json!([{
            "code": "child_workflow_nested",
            "location": {"kind": "workflow", "path": "workflow.yaml"},
            "workflowLocation": {"kind": "step_workflow", "step": "parts"},
        }]),
    )
}

// A tree whose nesting the runner's `useful` refuses is declined with the code it reports.
#[tokio::test]
async fn refused_publication_declines_with_the_reported_validation_facts() {
    assert_eq!(
        decline_of_refused_publication(&nested_child_report()).await,
        Some(refused_publication(ValidationFacts::new(
            Some("child_workflow_nested"),
            Some("step_workflow"),
            Some("workflow.yaml"),
            Some("parts"),
        )))
    );
}

// The run a refused tree ends `rejected` names the decline the runner sent and the
// validation code, never the path or the step.
#[tokio::test]
async fn refused_publication_names_the_decline_on_the_run_event() {
    let (recorder, capture) = crate::telemetry::test_recorder("rbt_fixture");
    let report = nested_child_report();
    let mut fixture = fixture_recording(
        TREE_DIGEST,
        "exited",
        "\"planned\"",
        &[("TREE_TEST_PUBLISH_REPORT", &report)],
        Some(recorder),
    );
    assert!(
        prepare_offered(&mut fixture.manager, &fixture.offer)
            .await
            .is_some()
    );

    let run = capture.event("runner.run");
    for (key, value) in [
        ("um.run.result", "rejected"),
        ("um.outcome", "rejected"),
        ("um.protocol.decline_type", "execution_spec_invalid"),
        ("um.protocol.decline_reason", "workflow_source_invalid"),
        ("um.diagnostic.stage", "workflow_tree_publication"),
        (
            "um.protocol.decline_cause",
            "workflow_tree_publication_refused",
        ),
        ("um.workflow.validation_code", "child_workflow_nested"),
        ("um.workflow.validation_location", "step_workflow"),
    ] {
        assert_eq!(run.get(key), Some(&json!(value)), "{key}");
    }
    assert_eq!(run.get("error.type"), None);
    for leaked in ["workflow.yaml", "parts"] {
        assert!(
            run.values().all(|value| value != leaked),
            "{leaked} is on the run record"
        );
    }
}

// A fact the report does not hold, or that is not the offered tree's path or a step id, is
// left out; a report the runner cannot read, of another outcome or listing no failure
// declines the same way without any.
#[tokio::test]
async fn refused_publication_sends_only_the_facts_it_can_read() {
    let failure = |location: Value, workflow_location: Option<Value>| {
        let mut entry = json!({"code": "child_workflow_nested", "location": location});
        if let Some(workflow_location) = workflow_location {
            entry["workflowLocation"] = workflow_location;
        }
        json!([entry])
    };
    let nested = || {
        failure(
            json!({"kind": "workflow", "path": "workflow.yaml"}),
            Some(json!({"kind": "step_workflow", "step": "parts"})),
        )
    };
    let cases = [
        (
            publish_report(
                "invalid",
                failure(
                    json!({"kind": "workflow", "path": "/srv/work/private/tree/workflow.yaml"}),
                    Some(json!({"kind": "step_workflow", "step": "parts"})),
                ),
            ),
            ValidationFacts::new(
                Some("child_workflow_nested"),
                Some("step_workflow"),
                None,
                Some("parts"),
            ),
        ),
        (
            publish_report(
                "invalid",
                failure(
                    json!({"kind": "workflow", "path": "parts/workflow.yaml"}),
                    Some(json!({"kind": "step_workflow", "step": "parts"})),
                ),
            ),
            ValidationFacts::new(
                Some("child_workflow_nested"),
                Some("step_workflow"),
                None,
                Some("parts"),
            ),
        ),
        (
            publish_report(
                "invalid",
                failure(
                    json!({"kind": "step", "path": "bin/check.sh", "step": "build"}),
                    None,
                ),
            ),
            ValidationFacts::new(
                Some("child_workflow_nested"),
                Some("step"),
                Some("bin/check.sh"),
                Some("build"),
            ),
        ),
        (
            publish_report(
                "invalid",
                failure(
                    json!({"kind": "workflow", "path": "workflow.yaml"}),
                    Some(json!({"kind": "step_workflow", "step": "9 lives"})),
                ),
            ),
            ValidationFacts::new(
                Some("child_workflow_nested"),
                Some("step_workflow"),
                Some("workflow.yaml"),
                None,
            ),
        ),
        (publish_report("refused", nested()), None),
        (publish_report("invalid", json!([])), None),
        (String::new(), None),
    ];
    for (report, facts) in cases {
        assert_eq!(
            decline_of_refused_publication(&report).await,
            Some(refused_publication(facts)),
            "{report}"
        );
    }
}

/// A mirror write as its run's `mirror/<NNNN>-<hook>.json` records it, with `detail`'s
/// members added.
fn mirror_write(hook: &str, action: Value, outcome: &str, detail: Value) -> Value {
    let mut write = json!({
        "schemaVersion": 1,
        "hook": hook,
        "at": "2026-07-23T00:00:05Z",
        "issue": "AUTO-143",
        "action": action,
        "outcome": outcome,
    });
    if let (Some(write), Value::Object(detail)) = (write.as_object_mut(), detail) {
        write.extend(detail);
    }
    write
}

fn comment_written() -> Value {
    mirror_write(
        "start",
        json!({"kind": "comment", "body": "Started."}),
        "written",
        json!({}),
    )
}

fn state_write(outcome: &str, detail: Value) -> Value {
    mirror_write(
        "outcome",
        json!({"kind": "state", "state": "Done", "binding": "doneState"}),
        outcome,
        detail,
    )
}

/// The `MirrorResult` a mirror write travels as: the write without `schemaVersion`.
fn mirror_result(mut write: Value) -> Value {
    write.as_object_mut().unwrap().remove("schemaVersion");
    write
}

#[tokio::test]
async fn resolution_is_written_before_create_and_the_finish_reports_the_mirror() {
    let mirror = tempfile::tempdir().unwrap();
    let writes = [comment_written(), state_write("written", json!({}))];
    for (name, write) in ["0001-start.json", "0002-outcome.json"].iter().zip(&writes) {
        fs::write(mirror.path().join(name), serde_json::to_vec(write).unwrap()).unwrap();
    }
    let mut fixture = fixture_with(
        TREE_DIGEST,
        "exited",
        "\"landed\"",
        &[("TREE_TEST_MIRROR", mirror.path().to_str().unwrap())],
    );
    fixture
        .offer
        .execution_spec
        .workflow_tree
        .as_mut()
        .unwrap()
        .resolution = json!({
        "linearTeam": {"kind": "linear.team", "value": "ENG", "id": "team_8c1b", "name": "Engineering"},
        "doneState": {"kind": "linear.state", "value": "Done", "id": "state_d0e", "name": "Done"},
        "ownedState": {"kind": "linear.state", "value": "In Progress"},
        "reviewers": {"kind": "members", "value": ["prn_01k0z6r1w8f4jy2m7q9v3x5abs"]},
    });
    let reports = execute(&mut fixture).await;

    // `run create` found the record beside the revision's snapshot: the Linear keys Cloud
    // resolved to an id, each exactly `{id, name}`.
    let resolution: Value =
        serde_json::from_slice(&fs::read(fixture.log.join("resolution.json")).unwrap()).unwrap();
    assert_eq!(
        resolution,
        json!({
            "doneState": {"id": "state_d0e", "name": "Done"},
            "linearTeam": {"id": "team_8c1b", "name": "Engineering"},
        })
    );
    let Some(ExecutionReport::TreeFinished { exit, .. }) = reports.last() else {
        panic!("expected a tree finish: {reports:#?}");
    };
    assert_eq!(
        exit,
        &TreeExit {
            chosen_outcome: Some("landed".to_owned()),
            mirror: writes.into_iter().map(mirror_result).collect(),
            claim_release: true,
            exports: Vec::new(),
        }
    );
}

/// The `workflowTree` of the protocol fixture's offer of a revision whose block holds the
/// `linear` and `github` integrations' bindings beside flat ones.
fn integration_bindings_tree() -> WorkflowTreeV1RunnerProjection {
    let CloudFrame::AssignmentOffer { execution_spec, .. } = decode_cloud_frame(include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../tests/fixtures/runner-protocol/v1/valid/cloud-assignment-offer-workflow-tree-integration-bindings.json"
    )))
    .unwrap() else {
        panic!("expected an assignment offer");
    };
    execution_spec.workflow_tree.unwrap()
}

/// The resolution record of `integration_bindings_tree`: its flat Linear key and, under
/// `linear`, the `linear` integration's bindings, each with the id Cloud resolved.
fn integration_record() -> Value {
    json!({
        "linearTeam": {"id": "team_8c1b", "name": "Engineering"},
        "linear": {
            "team": {"id": "team_3d9e", "name": "Automation"},
            "ownedState": {"id": "state_71c0", "name": "Engineering"},
        },
    })
}

// The record takes each flat `linear.team` and `linear.state` key resolved to an id and,
// under the member `linear`, each `team` and `state` binding of the `linear` integration
// resolved to one; an integration's account, a binding without an id and every other
// integration's entry are left out.
#[test]
fn resolution_record_takes_the_linear_integrations_resolved_bindings() {
    assert_eq!(
        super::resolution_record(&integration_bindings_tree().resolution),
        integration_record()
    );
    for (resolution, record) in [
        (
            json!({"linear": {"bindings": {
                "team": {"kind": "team", "value": "AUTO", "id": "team_3d9e"},
                "done": {"kind": "state", "value": "Done"},
                "repo": {"kind": "repository", "value": "acme/platform", "id": "repo_9f1"},
            }}}),
            json!({"linear": {"team": {"id": "team_3d9e", "name": "AUTO"}}}),
        ),
        (
            json!({"linear": {"account": {"id": "org_5f2a", "name": "Acme"}}}),
            json!({}),
        ),
        (
            json!({"linear": {
                "account": {"id": "org_5f2a"},
                "bindings": {"team": {"kind": "team", "value": "AUTO", "id": ""}},
            }}),
            json!({}),
        ),
        (
            json!({"github": {
                "account": {"id": "inst_40211"},
                "bindings": {"repository": {
                    "kind": "repository", "value": "acme/platform", "id": "repo_9f1", "name": "platform",
                }},
            }}),
            json!({}),
        ),
        (
            json!({"linear": {"kind": "linear.team", "value": "ENG", "id": "team_8c1b", "name": "Engineering"}}),
            json!({"linear": {"id": "team_8c1b", "name": "Engineering"}}),
        ),
    ] {
        assert_eq!(
            super::resolution_record(&resolution),
            record,
            "{resolution:#}"
        );
    }
}

// The publish is given the block's bindings as they came, each integration's group under its id,
// and `run create` finds the record of the flat key and the `linear` integration's bindings.
#[tokio::test]
async fn integration_bindings_are_published_as_offered_and_their_ids_recorded() {
    let mut fixture = fixture(TREE_DIGEST, "exited", "\"landed\"");
    let offered = integration_bindings_tree();
    let tree = fixture.offer.execution_spec.workflow_tree.as_mut().unwrap();
    tree.bindings = offered.bindings.clone();
    tree.resolution = offered.resolution;
    execute(&mut fixture).await;

    let read = |name: &str| -> Value {
        serde_json::from_slice(&fs::read(fixture.log.join(name)).unwrap()).unwrap()
    };
    assert_eq!(read("bindings.json"), offered.bindings);
    assert_eq!(read("resolution.json"), integration_record());
}

/// A root that declares the `linear` integration's bindings `team` and `done` beside one flat
/// `linear.state` binding, and runs one `cmd` step.
const INTEGRATION_TREE_FILES: &[TreeFile] = &[TreeFile {
    path: "workflow.yaml",
    bytes: b"schemaVersion: 1\nname: build\nrequires:\n  integrations:\n    linear:\n      bindings:\n        team: {kind: team}\n        done: {kind: state}\nbindings:\n  ownedState: {kind: linear.state}\nsteps:\n  build:\n    kind: cmd\n    command:\n      argv: [\"true\"]\n",
    executable: false,
}];

// The release's own publish takes a block holding the `linear` integration's bindings as the
// revision's bindings file, and the store's readers answer the record the runner writes beside it
// by `linear.<name>`.
#[tokio::test]
async fn the_built_publish_takes_integration_bindings_and_the_store_reads_their_ids() {
    let scratch = tempfile::tempdir().unwrap();
    for file in INTEGRATION_TREE_FILES {
        fs::write(scratch.path().join(file.path), file.bytes).unwrap();
    }
    let validated = useful_execution::validate_workflow_tree(scratch.path()).unwrap();
    let digest = format!(
        "{}:{}",
        validated.digest.algorithm.as_str(),
        validated.digest.value
    );
    let mut fixture = fixture_sourced(
        &digest,
        "exited",
        "\"landed\"",
        &[],
        None,
        tuned(super::command::SHORT_COMMAND_BOUND),
        fixture_source_broker,
        OfferedTree {
            files: INTEGRATION_TREE_FILES,
            useful: |_| built_useful(),
        },
    );
    let tree = fixture.offer.execution_spec.workflow_tree.as_mut().unwrap();
    tree.digest = digest;
    tree.stop_before = None;
    tree.bindings = json!({
        "ownedState": {"kind": "linear.state", "value": "In Progress"},
        "linear": {
            "team": {"kind": "team", "value": "AUTO"},
            "done": {"kind": "state", "value": "Done"},
        },
    });
    tree.resolution = json!({
        "ownedState": {"kind": "linear.state", "value": "In Progress", "id": "state_1a7", "name": "In Progress"},
        "linear": {
            "account": {"id": "org_5f2a", "name": "Acme"},
            "bindings": {
                "team": {"kind": "team", "value": "AUTO", "id": "team_3d9e", "name": "Automation"},
                "done": {"kind": "state", "value": "Done", "id": "state_d0e", "name": "Done"},
            },
        },
    });
    // Accepted: the publish took the block as its bindings file and reported the offered
    // digest.
    assert_eq!(
        prepare_offered(&mut fixture.manager, &fixture.offer).await,
        None
    );

    let home = fixture
        ._temporary
        .path()
        .join("work")
        .join(BOOT)
        .join(&fixture.offer.assignment_id)
        .join("private/home");
    let definition = super::command::only_entry(&home.join("workflows")).unwrap();
    let id = definition.file_name().unwrap().to_str().unwrap();
    let store = useful_execution::WorkflowHome::from_lookup(|name| {
        (name == "USEFUL_HOME").then(|| home.clone().into_os_string())
    })
    .unwrap();
    let texts = |pairs: [(&str, &str); 3]| {
        pairs
            .into_iter()
            .map(|(key, value)| (key.to_owned(), value.to_owned()))
            .collect::<BTreeMap<_, _>>()
    };
    assert_eq!(
        useful_execution::read_revision_bindings(&store, id, 1)
            .unwrap()
            .text_values_by_reference(),
        texts([
            ("linear.done", "Done"),
            ("linear.team", "AUTO"),
            ("ownedState", "In Progress"),
        ])
    );
    assert_eq!(
        store.revision_resolution(id, 1).unwrap(),
        Some(texts([
            ("linear.done", "state_d0e"),
            ("linear.team", "team_3d9e"),
            ("ownedState", "state_1a7"),
        ]))
    );
}

/// An exited record whose run's `mirror/` holds `writes`, the first `earlier_writes` of them
/// an earlier attempt's.
fn exited_with(writes: &[Value], earlier_writes: usize) -> super::records::TreeRecord {
    super::records::TreeRecord {
        mirror: writes
            .iter()
            .map(|write| serde_json::from_value(write.clone()).unwrap())
            .collect(),
        earlier_writes,
        ..exited("landed")
    }
}

/// `exit` on a tree run's finish, as the runner encodes it for Cloud, beside the artifact
/// delivery every tree run's finish carries.
fn encode_finish(exit: TreeExit) -> Result<Vec<u8>, useful_runner_protocol::EncodeError> {
    encode_runner_frame(&RunnerFrame::ExecutionFinished {
        envelope: RunnerEnvelope {
            message_id: "rmsg_01k0z6r1w8f4jy2m7q9v3x5abc".to_owned(),
            runner_id: "rnr_01k0z6r1w8f4jy2m7q9v3x5abc".to_owned(),
            boot_id: "rbt_01k0z6r1w8f4jy2m7q9v3x5abc".to_owned(),
            sequence: 7,
            sent_at: "2026-07-23T00:00:06Z".to_owned(),
        },
        assignment_id: "asn_01k0z6r1w8f4jy2m7q9v3x5abc".to_owned(),
        attempt_id: "atm_01k0z6r1w8f4jy2m7q9v3x5abc".to_owned(),
        occurred_at: "2026-07-23T00:00:05Z".to_owned(),
        final_execution_event_sequence: 1,
        outcome: TransportResult::Succeeded.outcome(),
        artifact_delivery: json!({
            "outcome": "failed",
            "phase": "preparation",
            "code": "delivery_internal_failure",
        }),
        diagnostic: None,
        tree_exit: Some(exit),
    })
}

// The runner asks for its claim's release only after its own confirmed departure, a
// written state move or a guard that held because the issue already left; a failed or
// uncertain write, or no outcome write, asks for none.
#[test]
fn claim_release_is_requested_only_after_a_confirmed_departure() {
    let failed = |code: &str| {
        state_write(
            "failed",
            json!({"code": code, "diagnostic": "The update was not confirmed."}),
        )
    };
    for (writes, release) in [
        (vec![], false),
        (vec![comment_written()], false),
        (
            vec![comment_written(), state_write("written", json!({}))],
            true,
        ),
        (
            vec![state_write("skipped", json!({"reason": "guard_held"}))],
            true,
        ),
        (vec![failed("mirror_write_rejected")], false),
        (vec![failed("mirror_unavailable")], false),
    ] {
        let TreeConclusion::Terminal { exit, .. } = conclude_documented(
            Some(&exited_with(&writes, 0)),
            Some(&result_document("succeeded")),
            None,
        ) else {
            panic!("an exited record has a result");
        };
        assert_eq!(exit.claim_release, release, "{writes:#?}");
        assert_eq!(
            exit.mirror,
            writes
                .iter()
                .cloned()
                .map(mirror_result)
                .collect::<Vec<_>>()
        );
        // Each item is a `MirrorResult` the protocol admits.
        encode_finish(exit).unwrap();
    }

    // A frame carries at most 1,024 results: the latest, whose outcome write still counts.
    let mut writes = vec![comment_written(); 1_100];
    writes.push(state_write("written", json!({})));
    let TreeConclusion::Terminal { exit, .. } = conclude_documented(
        Some(&exited_with(&writes, 0)),
        Some(&result_document("succeeded")),
        None,
    ) else {
        panic!("an exited record has a result");
    };
    assert_eq!(exit.mirror.len(), 1_024);
    assert_eq!(
        exit.mirror.last(),
        Some(&mirror_result(writes[1_100].clone()))
    );
    assert!(exit.claim_release);
    encode_finish(exit).unwrap();
}

// A start comment skipped `start_announced` travels `skipped` with no `reason`, a value the
// protocol's `MirrorResult` does not name, and confirms no departure.
#[test]
fn a_start_announced_skip_travels_without_its_reason() {
    let start = mirror_write(
        "start",
        json!({"kind": "comment", "body": "Started."}),
        "skipped",
        json!({"reason": "start_announced"}),
    );
    let outcome = state_write("written", json!({}));
    let writes = [start.clone(), outcome.clone()];
    let TreeConclusion::Terminal { exit, .. } = conclude_documented(
        Some(&exited_with(&writes, 0)),
        Some(&result_document("succeeded")),
        None,
    ) else {
        panic!("an exited record has a result");
    };
    assert_eq!(
        exit.mirror,
        vec![
            json!({
                "hook": start["hook"],
                "at": start["at"],
                "issue": start["issue"],
                "action": start["action"],
                "outcome": start["outcome"],
            }),
            mirror_result(outcome),
        ]
    );
    // Each item is a `MirrorResult` the protocol admits.
    encode_finish(exit).unwrap();

    let TreeConclusion::Terminal { exit, .. } = conclude_documented(
        Some(&exited_with(&[start], 0)),
        Some(&result_document("succeeded")),
        None,
    ) else {
        panic!("an exited record has a result");
    };
    assert!(!exit.claim_release);
}

// Only a departure the attempt's own outcome write confirmed requests release; an earlier
// attempt's write is still reported but confirms nothing for it.
#[test]
fn claim_release_counts_only_the_attempt_own_outcome_write() {
    let failed = state_write(
        "failed",
        json!({"code": "mirror_write_rejected", "diagnostic": "The update was not confirmed."}),
    );
    let guard_held = || state_write("skipped", json!({"reason": "guard_held"}));
    for (earlier, own, release) in [
        (
            vec![comment_written(), state_write("written", json!({}))],
            vec![failed.clone()],
            false,
        ),
        (vec![state_write("written", json!({}))], vec![], false),
        (vec![guard_held()], vec![comment_written()], false),
        (
            vec![state_write("written", json!({}))],
            vec![state_write("written", json!({}))],
            true,
        ),
        (vec![failed.clone()], vec![guard_held()], true),
    ] {
        let writes = earlier.iter().chain(&own).cloned().collect::<Vec<_>>();
        let TreeConclusion::Terminal { exit, .. } = conclude_documented(
            Some(&exited_with(&writes, earlier.len())),
            Some(&result_document("succeeded")),
            None,
        ) else {
            panic!("an exited record has a result");
        };
        assert_eq!(exit.claim_release, release, "{earlier:#?} then {own:#?}");
        assert_eq!(
            exit.mirror,
            writes.into_iter().map(mirror_result).collect::<Vec<_>>()
        );
    }
}

/// The progress reports among `reports`: sequence, attempt, state and position.
fn progress(reports: &[ExecutionReport]) -> Vec<(u64, u64, &'static str, Value)> {
    reports
        .iter()
        .filter_map(|report| match report {
            ExecutionReport::TreeProgress {
                progress_sequence,
                progress,
                ..
            } => Some((
                *progress_sequence,
                progress.attempt,
                if progress.wait.is_some() {
                    "waiting"
                } else {
                    "running"
                },
                Value::Array(progress.position.clone()),
            )),
            _ => None,
        })
        .collect()
}

/// The engine attempt and resume steps of each progress report, in report order.
fn progress_resume_steps(reports: &[ExecutionReport]) -> Vec<(u64, Option<Vec<&str>>)> {
    reports
        .iter()
        .filter_map(|report| match report {
            ExecutionReport::TreeProgress { progress, .. } => Some((
                progress.attempt,
                progress
                    .resumed_from
                    .as_ref()
                    .map(|steps| steps.iter().map(String::as_str).collect()),
            )),
            _ => None,
        })
        .collect()
}

fn terminal_count(reports: &[ExecutionReport]) -> usize {
    reports.iter().filter(|report| report.is_terminal()).count()
}

fn resumes(log: &Path) -> usize {
    fs::read_to_string(log.join("resume.log")).map_or(0, |resumed| resumed.lines().count())
}

/// Polls `resumes(log)` every 10 ms while `pending` holds for it. Unbounded on its own:
/// a caller wraps it in `with_watchdog`, so an expiry names the test's line.
async fn poll_resumes_while(log: &Path, pending: impl Fn(usize) -> bool) {
    while pending(resumes(log)) {
        crate::service::Sleeper::sleep(&crate::service::TokioSleeper, Duration::from_millis(10))
            .await;
    }
}

fn chosen_outcome(reports: &[ExecutionReport]) -> Option<String> {
    match reports.last() {
        Some(ExecutionReport::TreeFinished { exit, .. }) => exit.chosen_outcome.clone(),
        other => panic!("expected a tree finish: {other:#?}"),
    }
}

async fn start(fixture: &mut Fixture) {
    assert_eq!(
        prepare_offered(&mut fixture.manager, &fixture.offer).await,
        None
    );
    start_offered(&mut fixture.manager, &fixture.offer).spawn();
}

#[tokio::test]
async fn external_wait_is_evaluated_at_once_and_each_interval_until_it_continues() {
    let mut fixture = fixture_with(
        TREE_DIGEST,
        "waiting",
        "null",
        &[
            ("TREE_TEST_WAIT_KIND", "external"),
            ("TREE_TEST_WAIT_SOURCE", "github"),
            ("TREE_TEST_RESUMES", "held held continue"),
        ],
    );
    start(&mut fixture).await;
    wait_for_reports(&mut fixture.manager, |reports| {
        progress(reports)
            .iter()
            .any(|(_, attempt, state, _)| *attempt == 2 && *state == "running")
    })
    .await;
    fs::write(fixture.log.join("proceed"), b"").unwrap();
    let reports = finished_reports(&mut fixture.manager).await;

    assert_eq!(resumes(&fixture.log), 3);
    assert!(
        fs::read_to_string(fixture.log.join("resume.log"))
            .unwrap()
            .lines()
            .all(|run| run.ends_with("/runs/run_01k0z6r1w8f4jy2m7q9v3x5loc"))
    );
    assert_eq!(
        progress(&reports),
        [
            (1, 1, "waiting", json!(["merge"])),
            (2, 2, "running", json!(["merge"])),
        ]
    );
    let Some(ExecutionReport::TreeProgress { progress, .. }) = reports
        .iter()
        .find(|report| matches!(report, ExecutionReport::TreeProgress { .. }))
    else {
        panic!("expected a progress report: {reports:#?}");
    };
    let wait = progress.wait.as_ref().unwrap();
    assert_eq!(
        (wait.kind.as_str(), wait.since.as_str(), &wait.step),
        ("external", "2026-07-23T00:00:05Z", &vec![json!("merge")])
    );
    assert!(progress.reported_at.ends_with('Z'));
    assert!(matches!(reports.first(), Some(ExecutionReport::Started)));
    assert_eq!(terminal_count(&reports), 1);
    let Some(ExecutionReport::TreeFinished { outcome, .. }) = reports.last() else {
        panic!("expected a tree finish: {reports:#?}");
    };
    assert_eq!(outcome["outcome"], "succeeded");
    assert_eq!(chosen_outcome(&reports).as_deref(), Some("landed"));
}

// A `host` wait is evaluated as an `external` one is, at once and at the held interval, never
// awaiting a control.
#[tokio::test]
async fn host_wait_is_evaluated_at_once_and_each_interval_until_it_continues() {
    let mut fixture = fixture_with(
        TREE_DIGEST,
        "waiting",
        "null",
        &[
            ("TREE_TEST_WAIT_KIND", "host"),
            ("TREE_TEST_WAIT_SOURCE", "host"),
            ("TREE_TEST_RESUMES", "held held continue"),
        ],
    );
    start(&mut fixture).await;
    wait_for_reports(&mut fixture.manager, |reports| {
        progress(reports)
            .iter()
            .any(|(_, attempt, state, _)| *attempt == 2 && *state == "running")
    })
    .await;
    fs::write(fixture.log.join("proceed"), b"").unwrap();
    let reports = finished_reports(&mut fixture.manager).await;

    assert_eq!(resumes(&fixture.log), 3);
    assert_eq!(order(&fixture.log), ["resume", "resume", "resume"]);
    assert_eq!(
        progress(&reports),
        [
            (1, 1, "waiting", json!(["merge"])),
            (2, 2, "running", json!(["merge"])),
        ]
    );
    let Some(ExecutionReport::TreeProgress { progress, .. }) = reports
        .iter()
        .find(|report| matches!(report, ExecutionReport::TreeProgress { .. }))
    else {
        panic!("expected a progress report: {reports:#?}");
    };
    let wait = progress.wait.as_ref().unwrap();
    assert_eq!(
        (wait.kind.as_str(), wait.since.as_str(), &wait.step),
        ("host", "2026-07-23T00:00:05Z", &vec![json!("merge")])
    );
    assert_eq!(terminal_count(&reports), 1);
    assert_eq!(chosen_outcome(&reports).as_deref(), Some("landed"));
}

const CREDENTIAL_WAIT_FACTS: &str = r#"{"requirements":[{"provider":"codex","met":false,"reason":"exhausted","repairers":["member","host"],"resetsAt":"2026-07-23T00:05:00Z"}]}"#;

fn credential_wait_fixture(resumes: &str) -> Fixture {
    let payload = format!(r#"{{"credential":{CREDENTIAL_WAIT_FACTS}}}"#);
    fixture_with(
        TREE_DIGEST,
        "waiting",
        "null",
        &[
            ("TREE_TEST_WAIT_KIND", "credential"),
            (
                "TREE_TEST_WAIT_RULE",
                r#"{"source":"credential","event":["credential.reset"],"where":"event.run == run.id and event.wait == wait.id"}"#,
            ),
            ("TREE_TEST_WAIT_PAYLOAD", &payload),
            ("TREE_TEST_RESUMES", resumes),
        ],
    )
}

#[tokio::test]
async fn credential_wait_reports_its_facts_and_is_evaluated_until_it_continues() {
    let mut fixture = credential_wait_fixture("held held continue");
    start(&mut fixture).await;
    wait_for_reports(&mut fixture.manager, |reports| {
        progress(reports)
            .iter()
            .any(|(_, attempt, state, _)| *attempt == 2 && *state == "running")
    })
    .await;
    fs::write(fixture.log.join("proceed"), b"").unwrap();
    let reports = finished_reports(&mut fixture.manager).await;

    assert_eq!(order(&fixture.log), ["resume", "resume", "resume"]);
    assert_eq!(
        progress(&reports),
        [
            (1, 1, "waiting", json!(["merge"])),
            (2, 2, "running", json!(["merge"])),
        ]
    );
    let facts: Value = serde_json::from_str(CREDENTIAL_WAIT_FACTS).unwrap();
    let waits = reported_waits(&reports, &fixture.offer);
    assert_eq!(waits.len(), 1);
    // The host can repair this credential, so the wait requests no release.
    assert_eq!(
        waits[0].0,
        json!({
            "kind": "credential",
            "since": WAIT_SINCE,
            "step": ["merge"],
            "credential": facts,
        })
    );
    assert_eq!(terminal_count(&reports), 1);
    assert_eq!(chosen_outcome(&reports).as_deref(), Some("landed"));
}

#[test]
fn credential_wait_is_unreadable_until_its_facts_are_valid() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("wait.json");
    let mut record = json!({
        "kind": "credential",
        "since": WAIT_SINCE,
        "step": ["merge"],
        "then": "merge",
        "rule": {
            "source": "credential",
            "event": ["credential.reset"],
            "where": "event.run == run.id and event.wait == wait.id",
        },
        "payload": {},
    });
    fs::write(&path, record.to_string()).unwrap();
    assert!(super::records::read_wait(directory.path()).is_none());

    let facts: Value = serde_json::from_str(CREDENTIAL_WAIT_FACTS).unwrap();
    record["payload"]["credential"] = facts.clone();
    record["payload"]["credential"]["requirements"][0]["repairers"] = json!(["member", "member"]);
    fs::write(&path, record.to_string()).unwrap();
    assert!(super::records::read_wait(directory.path()).is_none());

    record["payload"]["credential"] = facts;
    fs::write(&path, record.to_string()).unwrap();
    assert!(super::records::read_wait(directory.path()).is_some());
}

/// The `since` of the wait the injected `useful` leaves a waiting run on.
const WAIT_SINCE: &str = "2026-07-23T00:00:05Z";
const CONTROL_ID: &str = "rct_01k0z6r1w8f4jy2m7q9v3x5acr";

/// The contract fixture's `run_control` effect for the fixture's assignment, as control `id`
/// carrying `control`, decoded as the connection decodes the frame.
fn run_control(fixture: &Fixture, id: &str, control: Value) -> AssignmentRunControl {
    run_control_for(&fixture.offer, id, control)
}

/// `run_control` for the assignment of `offer`.
fn run_control_for(offer: &AssignmentOffer, id: &str, control: Value) -> AssignmentRunControl {
    let mut frame: Value = serde_json::from_slice(include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../tests/fixtures/runner-protocol/v1/valid/cloud-run-control-answer.json"
    )))
    .unwrap();
    let payload = &mut frame["payload"];
    payload["assignmentId"] = json!(offer.assignment_id);
    payload["runId"] = json!(offer.run_id);
    payload["attemptId"] = json!(offer.attempt_id);
    payload["controlId"] = json!(id);
    payload["control"] = control;
    let CloudFrame::RunControl {
        effect_id,
        assignment_id,
        run_id,
        attempt_id,
        control,
        ..
    } = decode_cloud_frame(&serde_json::to_vec(&frame).unwrap()).unwrap()
    else {
        panic!("expected a run control");
    };
    AssignmentRunControl {
        effect_id,
        assignment_id,
        run_id,
        attempt_id,
        control,
    }
}

/// Hands control `id` to the fixture's manager as the connection does a `run_control`.
fn send_control(fixture: &mut Fixture, id: &str, control: Value) {
    let control = run_control(fixture, id, control);
    fixture.manager.handle_run_control(control).unwrap();
}

/// A control of `kind` resolving the fixture's wait of `wait_kind`.
fn resolving(kind: &str, wait_kind: &str) -> Value {
    json!({"kind": kind, "wait": {"kind": wait_kind, "since": WAIT_SINCE}})
}

/// The control applications among `reports`, in order.
fn control_applications(reports: &[ExecutionReport]) -> Vec<RunControlApplication> {
    reports
        .iter()
        .filter_map(|report| match report {
            ExecutionReport::RunControlApplied { application } => Some(application.clone()),
            _ => None,
        })
        .collect()
}

fn applied(id: &str, action_outcome: &str) -> RunControlApplication {
    RunControlApplication {
        control_id: id.to_owned(),
        outcome: RunControlOutcome::Applied {
            action_outcome: action_outcome.to_owned(),
        },
    }
}

/// Cancels the fixture's assignment gracefully.
fn cancel_assignment(fixture: &mut Fixture) {
    fixture
        .manager
        .handle_cancel(AssignmentCancel {
            effect_id: "eff_01k0z6r1w8f4jy2m7q9v3x5abm".to_owned(),
            assignment_id: fixture.offer.assignment_id.clone(),
            run_id: fixture.offer.run_id.clone(),
            attempt_id: fixture.offer.attempt_id.clone(),
            request_id: "cmd_01k0z6r1w8f4jy2m7q9v3x5abm".to_owned(),
            mode: CancellationMode::Graceful,
        })
        .unwrap();
}

/// A fixture whose run waits on a wait of `kind` that only a control resolves, the next
/// `resume` continuing it to `landed`.
fn control_wait_fixture(kind: &str, variables: &[(&str, &str)]) -> Fixture {
    control_wait_fixture_bounded(kind, variables, super::command::SHORT_COMMAND_BOUND)
}

/// `control_wait_fixture`, each short `useful` command abandoned once `bound` passes.
fn control_wait_fixture_bounded(
    kind: &str,
    variables: &[(&str, &str)],
    bound: Duration,
) -> Fixture {
    control_wait_fixture_tuned(kind, variables, tuned(bound))
}

/// `control_wait_fixture`, its tree-run dependencies those `tune` makes of the defaults.
fn control_wait_fixture_tuned(
    kind: &str,
    variables: &[(&str, &str)],
    tune: impl FnOnce(TreeRunDependencies) -> TreeRunDependencies,
) -> Fixture {
    let fixture = fixture_sourced(
        TREE_DIGEST,
        "waiting",
        "null",
        &[
            [
                ("TREE_TEST_WAIT_KIND", kind),
                ("TREE_TEST_WAIT_SOURCE", "um"),
                ("TREE_TEST_RESUMES", "continue"),
            ]
            .as_slice(),
            variables,
        ]
        .concat(),
        None,
        tune,
        fixture_source_broker,
        TREE_FILES,
    );
    fs::write(fixture.log.join("proceed"), b"").unwrap();
    fixture
}

/// The minimum the disk-gate tests give a tree run's `useful` commands.
const GATED_MINIMUM: u64 = 5 * 1024 * 1024 * 1024;

/// The disk gate and step fence lines from `create` and `resume` of a run that waited for
/// an answer. The tree-run dependencies carry `gate` and the daemon offers `variables`.
async fn disk_gate_lines(
    gate: Option<(RunnerDiskGate, &Path)>,
    variables: &[(&str, &str)],
) -> [Vec<String>; 2] {
    let mut fixture = control_wait_fixture_tuned("answer", variables, move |dependencies| {
        let dependencies = tuned(super::command::SHORT_COMMAND_BOUND)(dependencies);
        match gate {
            Some((gate, fence)) => dependencies.with_disk_gate(gate, fence).unwrap(),
            None => dependencies,
        }
    });
    answer_after(&mut fixture, || ()).await;
    ["create.env", "resume.env"].map(|name| {
        logged_lines(&fixture.log, name)
            .into_iter()
            .filter(|line| {
                line.starts_with("USEFUL_RUNNER_DISK_GATE=")
                    || line.starts_with("USEFUL_RUNNER_STEP_FENCE=")
            })
            .collect()
    })
}

// The run's `create` and `resume` are each given the disk gate and step fence.
#[tokio::test]
async fn a_gated_tree_runs_useful_commands_carry_the_disk_gate() {
    let work_root = tempfile::tempdir().unwrap();
    let fence = work_root.path().join(".useful-runner-step-fence");
    fs::File::create(&fence).unwrap();
    let gate = RunnerDiskGate::new(work_root.path().to_owned(), GATED_MINIMUM).unwrap();
    let expected = [
        format!(
            "USEFUL_RUNNER_DISK_GATE={GATED_MINIMUM}:{}",
            work_root.path().display()
        ),
        format!("USEFUL_RUNNER_STEP_FENCE={}", fence.display()),
    ];

    let [created, resumed] = disk_gate_lines(Some((gate, &fence)), &[]).await;

    for mut lines in [created, resumed] {
        lines.sort();
        assert_eq!(lines, expected);
    }
}

// An ungated run discards the disk gate and step fence the daemon offers.
#[tokio::test]
async fn an_ungated_tree_runs_useful_commands_carry_no_disk_gate() {
    let offered = format!("{GATED_MINIMUM}:/offered/work-root");

    let [created, resumed] = disk_gate_lines(
        None,
        &[
            ("USEFUL_RUNNER_DISK_GATE", &offered),
            ("USEFUL_RUNNER_STEP_FENCE", "/offered/step-fence"),
        ],
    )
    .await;

    assert_eq!(created, Vec::<String>::new());
    assert_eq!(resumed, Vec::<String>::new());
}

#[tokio::test]
async fn an_ungated_tree_passes_the_previous_process_children_lock() {
    let work_root = tempfile::tempdir().unwrap();
    let lock_path = work_root
        .path()
        .join(super::super::workspace::CHILDREN_LOCK_FILE_NAME);
    fs::File::create(&lock_path).unwrap();
    let name = useful_execution::RUNNER_CHILDREN_LOCK_ENVIRONMENT;
    let mut fixture = control_wait_fixture_tuned(
        "answer",
        &[(name, "/offered/children-lock")],
        |dependencies| dependencies.with_children_lock(&lock_path),
    );

    answer_after(&mut fixture, || ()).await;

    let expected = format!("{name}={}", lock_path.display());
    for command in ["create.env", "resume.env"] {
        let lines = logged_lines(&fixture.log, command);
        assert!(lines.contains(&expected));
    }
}

async fn wait_for_waiting(fixture: &mut Fixture) {
    wait_for_reports(&mut fixture.manager, |reports| {
        progress(reports)
            .iter()
            .any(|(_, _, state, _)| *state == "waiting")
    })
    .await;
}

/// Whether `reports` hold a progress report in `state`, `running` or `waiting`.
fn reported_state(reports: &[ExecutionReport], state: &str) -> bool {
    progress(reports)
        .iter()
        .any(|(_, _, reported, _)| *reported == state)
}

/// Prepares and starts `offer`, a run beside the fixture's, under prepare, start and
/// authorization effects marked by `mark`, returning the preparation's decline, or `None`
/// once it is started.
async fn start_other(
    fixture: &mut Fixture,
    offer: &AssignmentOffer,
    mark: char,
) -> Option<AssignmentDecline> {
    let prepare = other_id("eff_01k0z6r1w8f4jy2m7q9v3x5acz", mark);
    if let (Some(decline), _) = prepare_continued(&mut fixture.manager, offer, &prepare).await {
        return Some(decline);
    }
    let start = other_id("eff_01k0z6r1w8f4jy2m7q9v3x5abh", mark);
    let authorization = other_id("eff_01k0z6r1w8f4jy2m7q9v3x5abk", mark);
    start_offered_with(&mut fixture.manager, offer, [&start, &authorization]).spawn();
    None
}

// The runner takes an offer while the run it holds waits, and neither run's end
// waits on the other.
#[tokio::test]
async fn an_offer_is_taken_while_the_held_run_waits_and_each_run_ends_alone() {
    let mut fixture = fixture_with(
        TREE_DIGEST,
        "waiting",
        "null",
        &[
            ("TREE_TEST_WAIT_KIND", "external"),
            ("TREE_TEST_WAIT_SOURCE", "github"),
        ],
    );
    let first = fixture.offer.clone();
    let second = other_offer(&first, '6');
    let work = fixture._temporary.path().join("work").join(BOOT);
    let first_directory = work.join(&first.assignment_id);
    let second_directory = work.join(&second.assignment_id);
    let first_log = per_run_log(&fixture, &first);
    let second_log = per_run_log(&fixture, &second);
    // The first run's `resume` holds its wait until the test answers `continue`; the second
    // run's `create` holds a running record until the test removes `running`, and the run
    // then waits once and lands.
    fs::write(first_log.join("proceed"), b"").unwrap();
    for (name, contents) in [("running", ""), ("answer", "continue"), ("proceed", "")] {
        fs::write(second_log.join(name), contents).unwrap();
    }
    start(&mut fixture).await;
    wait_for_assignment_reports(&mut fixture.manager, &first.assignment_id, |reports| {
        reported_state(reports, "waiting")
    })
    .await;

    assert_eq!(start_other(&mut fixture, &second, '6').await, None);
    wait_for_assignment_reports(&mut fixture.manager, &second.assignment_id, |reports| {
        reported_state(reports, "running")
    })
    .await;
    assert!(first_directory.is_dir());

    fs::write(first_log.join("answer"), "continue").unwrap();
    let first_reports =
        finished_assignment_reports(&mut fixture.manager, &first.assignment_id).await;
    assert!(matches!(
        first_reports.last(),
        Some(ExecutionReport::TreeFinished { outcome, .. }) if outcome["outcome"] == "succeeded"
    ));
    assert_eq!(chosen_outcome(&first_reports).as_deref(), Some("landed"));
    wait_for_assignment_settled(&mut fixture.manager, &first.assignment_id).await;
    assert!(first_directory.join("workspace").is_dir());
    assert!(second_directory.is_dir());
    assert!(second_directory.join("workspace").is_dir());
    assert_eq!(
        terminal_count(&queued_assignment_reports(
            &mut fixture.manager,
            &second.assignment_id
        )),
        0
    );

    fs::remove_file(second_log.join("running")).unwrap();
    let second_reports =
        finished_assignment_reports(&mut fixture.manager, &second.assignment_id).await;
    assert_eq!(chosen_outcome(&second_reports).as_deref(), Some("landed"));
}

// The manager holding a waiting tree run and a second run working gives an entry for each,
// with the wait the first run's loop read and the step running now the second's read beside
// its command.
#[tokio::test]
async fn the_overview_gives_the_wait_and_the_running_step_each_runs_loop_read() {
    let mut fixture = fixture_with(
        TREE_DIGEST,
        "waiting",
        "null",
        &[
            ("TREE_TEST_WAIT_KIND", "external"),
            ("TREE_TEST_WAIT_SOURCE", "github"),
        ],
    );
    let first = fixture.offer.clone();
    let second = other_offer(&first, '6');
    let first_log = per_run_log(&fixture, &first);
    let second_log = per_run_log(&fixture, &second);
    // The first run's `resume` holds its wait until the test answers `continue`; the second
    // run's `create` holds a running record of its running `merge` step until the test
    // removes `running`, and the run then waits once and lands.
    fs::write(first_log.join("proceed"), b"").unwrap();
    for (name, contents) in [("running", ""), ("answer", "continue"), ("proceed", "")] {
        fs::write(second_log.join(name), contents).unwrap();
    }
    stage_state(
        &second_log,
        "create",
        "",
        &[(1, vec![step("merge", "running")])],
    );
    start(&mut fixture).await;
    wait_for_assignment_reports(&mut fixture.manager, &first.assignment_id, |reports| {
        reported_state(reports, "waiting")
    })
    .await;
    assert_eq!(start_other(&mut fixture, &second, '6').await, None);

    let manager = &mut fixture.manager;
    let overview = crate::service::test_support::with_watchdog(async {
        loop {
            let overview = manager.overview_assignments();
            if overview.assignments.iter().any(|entry| {
                entry.assignment_id == second.assignment_id && !entry.running_steps.is_empty()
            }) {
                return overview;
            }
            crate::service::Sleeper::sleep(
                &crate::service::TokioSleeper,
                Duration::from_millis(10),
            )
            .await;
        }
    })
    .await
    .expect("the second run's read beside its command did not reach the overview");

    let merge = vec![named("merge")];
    let read: Vec<_> = overview
        .assignments
        .into_iter()
        .map(|entry| {
            (
                entry.assignment_id,
                entry.phase,
                entry.activity,
                entry.position,
                entry.wait,
                entry.running_steps,
            )
        })
        .collect();
    assert_eq!(
        read,
        [
            (
                second.assignment_id.clone(),
                OpenWord::Known(AssignmentPhase::Running),
                Some(OpenWord::Known(HeldRunState::Working)),
                Some(merge.clone()),
                None,
                vec![running_step(&[], 1, "merge", LiveStepState::Running)],
            ),
            (
                first.assignment_id.clone(),
                OpenWord::Known(AssignmentPhase::Waiting),
                Some(OpenWord::Known(HeldRunState::Waiting)),
                Some(merge.clone()),
                Some(OverviewWait {
                    kind: "external".to_owned(),
                    since: Some("2026-07-23T00:00:05Z".to_owned()),
                    step: merge,
                }),
                Vec::new(),
            ),
        ]
    );

    fs::write(first_log.join("answer"), "continue").unwrap();
    finished_assignment_reports(&mut fixture.manager, &first.assignment_id).await;
    fs::remove_file(second_log.join("running")).unwrap();
    finished_assignment_reports(&mut fixture.manager, &second.assignment_id).await;
}

// An offer that reaches the runner while the run it holds works is declined
// `capacity_unavailable`, and the held run goes on to its end.
#[tokio::test]
async fn an_offer_is_declined_while_the_held_run_works() {
    let mut fixture = fixture_with(
        TREE_DIGEST,
        "waiting",
        "null",
        &[
            ("TREE_TEST_WAIT_KIND", "external"),
            ("TREE_TEST_WAIT_SOURCE", "github"),
            ("TREE_TEST_RESUMES", "continue"),
        ],
    );
    fs::write(fixture.log.join("running"), b"").unwrap();
    fs::write(fixture.log.join("proceed"), b"").unwrap();
    start(&mut fixture).await;
    wait_for_reports(&mut fixture.manager, |reports| {
        reported_state(reports, "running")
    })
    .await;

    let second = other_offer(&fixture.offer, '6');
    assert_eq!(
        start_other(&mut fixture, &second, '6').await,
        Some(AssignmentDecline::CapacityUnavailable)
    );

    fs::remove_file(fixture.log.join("running")).unwrap();
    let reports = finished_reports(&mut fixture.manager).await;
    assert_eq!(chosen_outcome(&reports).as_deref(), Some("landed"));
}

// A run that reported a wait and then ended is not settled by a successor's offer, which
// Cloud may have made while the run waited, so its terminal report stays queued beside the
// successor.
#[tokio::test]
async fn a_successors_offer_keeps_the_terminal_report_of_a_run_that_waited() {
    let mut fixture = fixture_with(
        TREE_DIGEST,
        "waiting",
        "null",
        &[
            ("TREE_TEST_WAIT_KIND", "external"),
            ("TREE_TEST_WAIT_SOURCE", "github"),
        ],
    );
    let first = fixture.offer.clone();
    let second = other_offer(&first, '6');
    let first_log = per_run_log(&fixture, &first);
    let second_log = per_run_log(&fixture, &second);
    // The first run's `resume` holds its wait until the test answers `continue`; the second
    // run waits once and lands.
    fs::write(first_log.join("proceed"), b"").unwrap();
    for (name, contents) in [("answer", "continue"), ("proceed", "")] {
        fs::write(second_log.join(name), contents).unwrap();
    }
    start(&mut fixture).await;
    wait_for_assignment_reports(&mut fixture.manager, &first.assignment_id, |reports| {
        reported_state(reports, "waiting")
    })
    .await;
    // The first run leaves its wait and lands; nothing acknowledges its terminal report.
    fs::write(first_log.join("answer"), "continue").unwrap();
    let ended = ended_assignment_reports(&mut fixture.manager, &first.assignment_id).await;
    assert_eq!(chosen_outcome(&ended).as_deref(), Some("landed"));

    assert_eq!(start_other(&mut fixture, &second, '6').await, None);
    let first_reports = queued_assignment_reports(&mut fixture.manager, &first.assignment_id);
    assert_eq!(chosen_outcome(&first_reports).as_deref(), Some("landed"));

    let second_reports =
        finished_assignment_reports(&mut fixture.manager, &second.assignment_id).await;
    assert_eq!(chosen_outcome(&second_reports).as_deref(), Some("landed"));
}

struct WaitingRunWithCredentialSetup {
    fixture: Fixture,
    activity: Arc<super::RunActivity>,
    cloud: Arc<crate::service::test_support::FakeAgentLoginCloud>,
    _setup: Arc<crate::agent_login::setup::AgentLoginSetup>,
    state: tempfile::TempDir,
}

/// Admits a run that waits for a control, with its own credential setup.
async fn waiting_run_with_credential_setup(
    arrange: impl FnOnce(
        &mut Fixture,
        &crate::service::test_support::FakeAgentLoginCloud,
        &Arc<crate::service::control::LiveStatus>,
    ),
) -> WaitingRunWithCredentialSetup {
    use crate::agent_login::directory::LoginDirectory;
    use crate::agent_login::setup::AgentLoginSetup;
    use crate::service::control::{AdmissionAgentLogins, LiveStatus};
    use crate::service::test_support::{FakeAgentLoginCloud, fake_agent_login_setup};

    let mut fixture = control_wait_fixture("answer", &[]);
    let state = tempfile::tempdir().unwrap();
    let home = state.path().join("service-home");
    fs::create_dir(&home).unwrap();
    let directory = LoginDirectory::beside(&state.path().join("runner-state.json"));
    keep_agent_logins_in(&mut fixture.manager, directory);
    let cloud = FakeAgentLoginCloud::new();
    let (recorder, _capture) = crate::telemetry::test_recorder("rbt_01k0z6r1w8f4jy2m7q9v3x5abe");
    let setup = Arc::new(AgentLoginSetup::new(
        fake_agent_login_setup(Arc::clone(&cloud), &home, state.path(), recorder),
        || time::OffsetDateTime::from_unix_timestamp(1_794_450_000).unwrap(),
    ));
    let status = Arc::new(LiveStatus::new(
        "rbt_01k0z6r1w8f4jy2m7q9v3x5abe".to_owned(),
        "rrc_01k0z6r1w8f4jy2m7q9v3x5abe".to_owned(),
        None,
    ));
    fixture
        .manager
        .set_up_agent_logins_with(AdmissionAgentLogins::new(&setup, Arc::clone(&status)));
    arrange(&mut fixture, &cloud, &status);
    start(&mut fixture).await;
    wait_for_waiting(&mut fixture).await;
    let activity = waiting_activity(&mut fixture);
    WaitingRunWithCredentialSetup {
        fixture,
        activity,
        cloud,
        _setup: setup,
        state,
    }
}

/// The Codex home offered to the waiting assignment's next simulated step.
fn codex_home_for_step(log: &Path) -> Option<PathBuf> {
    use super::super::step_credentials::SOCKET_ENVIRONMENT;
    use useful_execution::{
        IntegrationAs, IntegrationProvider, StepCredentialRequest, StepCredentialRequirement,
    };

    let socket_prefix = format!("{SOCKET_ENVIRONMENT}=");
    let socket = logged_lines(log, "create.env")
        .iter()
        .find_map(|line| line.strip_prefix(&socket_prefix).map(PathBuf::from))
        .expect("the tree runtime's step credential socket");
    let environment = crate::service::test_support::resolve_fixture_step(
        &socket,
        StepCredentialRequest {
            workflow_path: "workflow.yaml".to_owned(),
            step: "merge".to_owned(),
            requirements: vec![StepCredentialRequirement {
                provider: IntegrationProvider::Codex,
                side: IntegrationAs::Any,
                declared: false,
                names: vec!["CODEX_HOME".to_owned()],
            }],
            withheld: Vec::new(),
            secrets: Vec::new(),
            retrying_credential_wait: false,
            agent: None,
        },
    );
    environment
        .get(std::ffi::OsStr::new("CODEX_HOME"))
        .map(PathBuf::from)
}

// A run admitted without a mode keeps its own GitHub token and refreshes it
// after a host-mode admission.
#[tokio::test]
async fn an_admission_in_host_beside_a_waiting_run_preserves_its_grant() {
    use crate::control_protocol::{AgentLoginProvider, CredentialMode};
    use crate::service::test_support::{FakeGrantToken, controlled_sleeper, fake_grant_token};

    let in_host = |offer: &AssignmentOffer| AssignmentOffer {
        credential_mode: Some(CredentialMode::Host),
        ..other_offer(offer, '6')
    };

    let mut first_log = PathBuf::new();
    let mut refreshes = None;
    let mut beside = waiting_run_with_credential_setup(|fixture, cloud, status| {
        cloud.answer_grant_token(AgentLoginProvider::Github, FakeGrantToken::Issue(3));
        let (sleeper, sleeps) = controlled_sleeper();
        fixture
            .manager
            .refresh_grant_tokens_with(sleeper, Arc::clone(status));
        refreshes = Some(sleeps);
        first_log = per_run_log(fixture, &fixture.offer);
        fs::write(first_log.join("proceed"), b"").unwrap();
    })
    .await;
    let mut refreshes = refreshes.unwrap();
    let first = beside.fixture.offer.clone();
    let token_file = crate::agent_login::directory::LoginDirectory::beside(
        &beside.state.path().join("runner-state.json"),
    )
    .grant_token(&first.assignment_id, AgentLoginProvider::Github)
    .unwrap()
    .0;
    let issued = fake_grant_token(AgentLoginProvider::Github, 3);
    assert_eq!(fs::read_to_string(&token_file).unwrap(), issued);
    let (_, refresh) = crate::service::test_support::with_watchdog(refreshes.recv())
        .await
        .expect("the waiting run's refresh sleeps")
        .unwrap();
    let asked = beside.cloud.grant_requests().len();

    let second = in_host(&first);
    assert_eq!(start_other(&mut beside.fixture, &second, '6').await, None);

    assert_eq!(fs::read_to_string(&token_file).unwrap(), issued);
    refresh.release();
    crate::service::test_support::with_watchdog(refreshes.recv())
        .await
        .expect("the waiting run's refresh sleeps again")
        .unwrap();
    assert_eq!(beside.cloud.grant_requests().len(), asked + 1);

    {
        let _command = beside.activity.start_command();
        assert_eq!(codex_home_for_step(&first_log), None);
    }
    send_control(
        &mut beside.fixture,
        CONTROL_ID,
        json!({
            "kind": "answer",
            "wait": {"kind": "answer", "since": WAIT_SINCE},
            "answers": [{"question": "scope", "text": "Only the API."}],
        }),
    );
    finished_assignment_reports(&mut beside.fixture.manager, &first.assignment_id).await;
    let resumed = logged_lines(&first_log, "resume.env");
    assert!(resumed.iter().all(|line| !line.starts_with("CODEX_HOME=")));
    assert!(resumed.contains(&format!("GH_TOKEN_FILE={}", token_file.display())));
}

/// Two runs of one manager, each waiting on an `approval` wait only a control resolves, each
/// keeping its own log: the fixture's run, then `other_offer`'s marked `6`, each reported
/// waiting. Returns the other offer and the two runs' logs.
async fn two_control_waits(fixture: &mut Fixture) -> (AssignmentOffer, PathBuf, PathBuf) {
    let first = fixture.offer.clone();
    let second = other_offer(&first, '6');
    let logs = (per_run_log(fixture, &first), per_run_log(fixture, &second));
    for log in [&logs.0, &logs.1] {
        fs::write(log.join("proceed"), b"").unwrap();
    }
    start(fixture).await;
    wait_for_assignment_reports(&mut fixture.manager, &first.assignment_id, |reports| {
        reported_state(reports, "waiting")
    })
    .await;
    assert_eq!(start_other(fixture, &second, '6').await, None);
    wait_for_assignment_reports(&mut fixture.manager, &second.assignment_id, |reports| {
        reported_state(reports, "waiting")
    })
    .await;
    (second, logs.0, logs.1)
}

// Each run the runner holds takes its own controls and trigger deliveries; one for one run
// neither drops nor takes the place of another's.
#[tokio::test]
async fn each_held_run_applies_its_own_controls_and_deliveries() {
    let mut fixture = control_wait_fixture("approval", &[]);
    let first = fixture.offer.clone();
    let (second, first_log, second_log) = two_control_waits(&mut fixture).await;
    let second_control = other_id(CONTROL_ID, '6');
    send_control(&mut fixture, CONTROL_ID, resolving("approve", "approval"));
    let control = run_control_for(&second, &second_control, resolving("approve", "approval"));
    fixture.manager.handle_run_control(control).unwrap();

    for (offer, log, control) in [
        (&first, &first_log, CONTROL_ID),
        (&second, &second_log, second_control.as_str()),
    ] {
        let reports = finished_assignment_reports(&mut fixture.manager, &offer.assignment_id).await;
        assert_eq!(
            control_applications(&reports),
            [applied(control, "recorded")]
        );
        assert_eq!(order(log), ["approve", "resume"]);
        assert_eq!(chosen_outcome(&reports).as_deref(), Some("landed"));
    }

    let mut fixture = control_wait_fixture("approval", &[("TREE_TEST_EVENT", "cancel")]);
    let first = fixture.offer.clone();
    let (second, first_log, second_log) = two_control_waits(&mut fixture).await;
    deliver_to(
        &mut fixture,
        &first,
        delivery("wtd_01k0z6r1w8f4jy2m7q9v3x5abt"),
    );
    let first_reports =
        finished_assignment_reports(&mut fixture.manager, &first.assignment_id).await;
    assert_eq!(
        applications(&first_reports)
            .iter()
            .map(|application| application.delivery_id.as_str())
            .collect::<Vec<_>>(),
        ["wtd_01k0z6r1w8f4jy2m7q9v3x5abt"]
    );
    assert_eq!(order(&first_log), ["event"]);
    assert_eq!(chosen_outcome(&first_reports).as_deref(), Some("canceled"));
    assert!(order(&second_log).is_empty());

    let control = run_control_for(&second, &second_control, resolving("approve", "approval"));
    fixture.manager.handle_run_control(control).unwrap();
    let second_reports =
        finished_assignment_reports(&mut fixture.manager, &second.assignment_id).await;
    assert!(applications(&second_reports).is_empty());
    assert_eq!(order(&second_log), ["approve", "resume"]);
    assert_eq!(chosen_outcome(&second_reports).as_deref(), Some("landed"));
}

fn cloud_wait_fixture() -> Fixture {
    control_wait_fixture(
        "external",
        &[(
            "TREE_TEST_WAIT_RULE",
            r#"{"source":"cloud","event":["run.ended"],"where":"event.runId == \"run_01k0z6r1w8f4jy2m7q9v3x5abt\" and event.outcome == \"ok\""}"#,
        )],
    )
}

/// A Cloud event routed to the given assignment just as the connection decoded it.
fn wait_event(offer: &AssignmentOffer, wait: &str) -> AssignmentRunWaitEvent {
    let mut frame: Value = serde_json::from_slice(include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../tests/fixtures/runner-protocol/v1/valid/cloud-run-wait-event.json"
    )))
    .unwrap();
    let payload = &mut frame["payload"];
    payload["assignmentId"] = json!(offer.assignment_id);
    payload["runId"] = json!(offer.run_id);
    payload["attemptId"] = json!(offer.attempt_id);
    payload["event"]["wait"] = json!(wait);
    payload["event"]["payload"]["outcome"] = json!("ok");
    let CloudFrame::RunWaitEvent {
        effect_id,
        assignment_id,
        run_id,
        attempt_id,
        event,
        ..
    } = decode_cloud_frame(&serde_json::to_vec(&frame).unwrap()).unwrap()
    else {
        panic!("expected a wait event")
    };
    AssignmentRunWaitEvent {
        effect_id,
        assignment_id,
        run_id,
        attempt_id,
        event,
    }
}

const RELEASE_WAIT_TREE: &[TreeFile] = &[
    TreeFile {
        path: "workflow.yaml",
        bytes: br#"schemaVersion: 1
name: releaseWait
environmentPassthrough: [SHARED]
outcomes: [landed, failed]
steps:
  prepare:
    kind: workflow
    workflow: child.yaml
    on:
      succeeded:
        wait: external
        runner: release
        then: finish
        rule: {source: cloud, event: run.ended, where: 'event.runId == "run_01k0z6r1w8f4jy2m7q9v3x5abt" and event.outcome == "ok"'}
      failed: exit.failed
  finish:
    kind: workflow
    workflow: child.yaml
    on: {succeeded: exit.landed, failed: exit.failed}
"#,
        executable: false,
    },
    TreeFile {
        path: "child.yaml",
        bytes: br#"schemaVersion: 1
environmentPassthrough: [SHARED]
steps:
  work:
    kind: cmd
    workspace: new
    command: {argv: [sh, -c, 'echo work >> "$SHARED/work"; while test -f "$SHARED/hold"; do sleep 0.05; done']}
"#,
        executable: false,
    },
];

async fn released_workspace(fixture: &mut Fixture, release: Value) -> (PathBuf, Value) {
    let workspace = start_record_tree(fixture).await;
    let reports = finished_reports(&mut fixture.manager).await;
    let terminal = encoded_frame(reports.last().unwrap(), &fixture.offer);
    assert_eq!(terminal["type"], "execution_released", "{reports:#?}");
    assert_eq!(terminal["payload"]["finalExecutionEventSequence"], 0);
    assert_eq!(terminal_count(&reports), 1);
    let wait = reported_waits(&reports, &fixture.offer).pop().unwrap().0;
    assert_eq!(wait["release"], release);
    assert_eq!(
        retention_reports(&settled_observations(&mut fixture.manager).await),
        [(
            fixture.offer.assignment_id.clone(),
            fixture.offer.attempt_id.clone(),
            workspace.display().to_string()
        )]
    );
    let authority = fs::read_to_string(
        workspace
            .parent()
            .unwrap()
            .join(".useful-runner-serve-attempt-v1"),
    )
    .unwrap();
    assert!(authority.lines().any(|line| line == "disposition=released"));
    acknowledge_retention(&mut fixture.manager);
    (workspace, wait)
}

#[tokio::test]
async fn release_wait_stores_the_waiting_record_and_takes_another_offer() {
    let gateway = RecordGateway::new(RecordFault::None);
    let shared = tempfile::tempdir().unwrap();
    let mut fixture = handover_fixture(&gateway, RELEASE_WAIT_TREE, shared.path());
    released_workspace(&mut fixture, json!({"resumesFrom": "finish"})).await;
    assert_eq!(
        gateway.state.lock().unwrap().kept_run_state().as_deref(),
        Some("waiting")
    );
    let second = other_offer(&fixture.offer, '6');
    assert_eq!(start_other(&mut fixture, &second, '6').await, None);
    let reports = finished_assignment_reports(&mut fixture.manager, &second.assignment_id).await;
    assert_eq!(
        encoded_frame(reports.last().unwrap(), &second)["type"],
        "execution_released"
    );
}

#[tokio::test]
async fn a_member_credential_wait_releases_then_holds_when_adopted() {
    use crate::control_protocol::AgentLoginProvider;
    use crate::service::test_support::FakeGrantToken;
    use useful_execution::IntegrationAs;

    let gateway = RecordGateway::new(RecordFault::None);
    let (mut fixture, issued, next, _) = adopted_member_credential_wait(&gateway).await;
    issued.cloud.answer_grant_token_at(
        AgentLoginProvider::Linear,
        IntegrationAs::Member,
        FakeGrantToken::Issue(3),
    );
    let reports = finished_assignment_reports(&mut fixture.manager, &next.assignment_id).await;
    assert!(
        matches!(reports.last(), Some(ExecutionReport::TreeFinished { outcome, .. })
            if outcome["outcome"] == "succeeded"),
        "{reports:#?}"
    );
}

#[tokio::test]
async fn retrying_an_adopted_credential_wait_reports_a_new_wait_and_releases() {
    let gateway = RecordGateway::new(RecordFault::None);
    let (mut fixture, _issued, next, wait_since) = adopted_member_credential_wait(&gateway).await;
    let control = run_control_for(
        &next,
        CONTROL_ID,
        json!({"kind": "retry", "wait": {"kind": "credential", "since": wait_since}}),
    );
    let reports_before_retry =
        queued_assignment_reports(&mut fixture.manager, &next.assignment_id).len();
    fixture.manager.handle_run_control(control).unwrap();

    let reports = finished_assignment_reports(&mut fixture.manager, &next.assignment_id).await;
    assert_eq!(
        control_applications(&reports),
        [applied(CONTROL_ID, "waiting")]
    );
    let waits = reported_waits(&reports[reports_before_retry..], &next);
    assert!(
        waits.iter().any(|(wait, _)| {
            wait["kind"] == "credential"
                && wait["since"]
                    .as_str()
                    .is_some_and(|since| since != wait_since)
        }),
        "{reports:#?}"
    );
    assert_eq!(
        encoded_frame(reports.last().unwrap(), &next)["type"],
        "execution_released",
        "{reports:#?}"
    );
}

async fn adopted_member_credential_wait(
    gateway: &RecordGateway,
) -> (
    Fixture,
    crate::service::test_support::tree_fixture::IssuedGithubToken,
    AssignmentOffer,
    String,
) {
    use crate::agent_login::cloud::{GrantTokenFailure, GrantTokenRefusal};
    use crate::control_protocol::{AgentLoginProvider, CredentialMode};
    use crate::service::test_support::FakeGrantToken;
    use useful_execution::IntegrationAs;

    const TREE: &[TreeFile] = &[TreeFile {
        path: "workflow.yaml",
        bytes: br#"schemaVersion: 1
name: build
requires: {integrations: {linear: {as: member}}}
steps:
  build: {kind: cmd, workspace: new, command: {argv: ["true"]}}
"#,
        executable: false,
    }];
    let (mut fixture, _) = record_fixture_with_files(gateway, TREE);
    no_source_offer(&mut fixture);
    fixture.offer.credential_mode = Some(CredentialMode::Cloud);
    let issued = issue_github_token(&mut fixture, &[]);
    let github = || listed_row("github", "GH_TOKEN", "GH_TOKEN_FILE");
    issued.cloud.answer_credential_providers(Ok(vec![github()]));
    issued.cloud.answer_grant_providers(Ok(vec![github()]));
    issued.cloud.answer_grant_token_at(
        AgentLoginProvider::Linear,
        IntegrationAs::Member,
        FakeGrantToken::Fail(GrantTokenFailure::Refused(GrantTokenRefusal::Unauthorized)),
    );

    let workspace = start_record_tree(&mut fixture).await;
    wait_for_missing_credential(&mut fixture, "linear", &["member"]).await;
    let reports = finished_reports(&mut fixture.manager).await;
    let wait = reported_waits(&reports, &fixture.offer).pop().unwrap().0;
    assert_eq!(wait["release"], json!({"resumesFrom": "build"}));
    let wait_since = wait["since"].as_str().unwrap().to_owned();
    assert_eq!(
        encoded_frame(reports.last().unwrap(), &fixture.offer)["type"],
        "execution_released"
    );
    assert_eq!(
        gateway.state.lock().unwrap().kept_run_state().as_deref(),
        Some("waiting")
    );
    settled_observations(&mut fixture.manager).await;
    acknowledge_retention(&mut fixture.manager);

    let next = continuation_of(&fixture.offer, BOOT, &workspace, &[], "cn1");
    assert_eq!(start_other(&mut fixture, &next, '6').await, None);
    let document =
        assignment_directory(&workspace, &next.assignment_id).join("private/tree-run.json");
    wait_for_record_condition(|| {
        fs::read(&document)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
            .is_some_and(|reply| {
                reply["command"] == "useful workflow run resume" && reply["outcome"] == "waiting"
            })
    })
    .await;
    let reports = queued_assignment_reports(&mut fixture.manager, &next.assignment_id);
    assert_eq!(terminal_count(&reports), 0);
    (fixture, issued, next, wait_since)
}

const NEEDS_ROOT: &[TreeFile] = &[
    TreeFile {
        path: "workflow.yaml",
        bytes: br#"schemaVersion: 1
name: releaseWait
environmentPassthrough: [SHARED]
outcomes: [landed, failed]
steps:
  prepare:
    kind: workflow
    workflow: prepare.yaml
    on:
      succeeded:
        wait: external
        runner: release
        then: finish
        rule: {source: cloud, event: run.ended, where: 'event.runId == "run_01k0z6r1w8f4jy2m7q9v3x5abt" and event.outcome == "ok"'}
      failed: exit.failed
  finish:
    kind: workflow
    workflow: finish.yaml
    on: {succeeded: exit.landed, failed: exit.failed}
"#,
        executable: false,
    },
    TreeFile {
        path: "prepare.yaml",
        bytes: br#"schemaVersion: 1
environmentPassthrough: [SHARED]
steps:
  work: {kind: cmd, command: {argv: [sh, -c, 'echo prepare >> "$SHARED/calls"']}}
"#,
        executable: false,
    },
    TreeFile {
        path: "finish.yaml",
        bytes: br#"schemaVersion: 1
environmentPassthrough: [SHARED]
steps:
  work: {kind: cmd, command: {argv: [sh, -c, 'echo finish >> "$SHARED/calls"']}}
"#,
        executable: false,
    },
];

// SC-CLOUDWAIT-2
#[tokio::test]
async fn release_wait_requiring_the_execution_root_releases_after_storage() {
    let gateway = RecordGateway::new(RecordFault::None);
    let shared = tempfile::tempdir().unwrap();
    let mut fixture = handover_fixture(&gateway, NEEDS_ROOT, shared.path());
    released_workspace(&mut fixture, json!({"resumesFrom": "prepare"})).await;
    assert_eq!(
        gateway.state.lock().unwrap().kept_run_state().as_deref(),
        Some("waiting")
    );
}

// Cloud wakes a released run for a match, a control or a trigger departure. A condition the
// runner polls has none of them, so its release wait keeps the runner.
#[tokio::test]
async fn release_wait_on_a_condition_the_runner_polls_keeps_the_runner() {
    const POLLED: &[TreeFile] = &[
        TreeFile {
            path: "workflow.yaml",
            bytes: br#"schemaVersion: 1
name: releaseWait
environmentPassthrough: [SHARED]
outcomes: [landed, failed]
steps:
  prepare:
    kind: workflow
    workflow: child.yaml
    on:
      succeeded:
        wait: external
        runner: release
        then: finish
        rule: {source: github, event: pull_request.queue_settled, where: 'event.state == "merged"'}
      failed: exit.failed
  finish:
    kind: workflow
    workflow: child.yaml
    on: {succeeded: exit.landed, failed: exit.failed}
"#,
            executable: false,
        },
        TreeFile {
            path: "child.yaml",
            bytes: RELEASE_WAIT_TREE[1].bytes,
            executable: false,
        },
    ];
    let gateway = RecordGateway::new(RecordFault::None);
    let shared = tempfile::tempdir().unwrap();
    let mut fixture = handover_fixture(&gateway, POLLED, shared.path());
    start_record_tree(&mut fixture).await;
    wait_for_waiting(&mut fixture).await;
    wait_for_record_condition(|| {
        gateway.state.lock().unwrap().kept_run_state().as_deref() == Some("waiting")
    })
    .await;
    // Ten held-wait intervals pass after the storage a release waits for.
    crate::service::Sleeper::sleep(&crate::service::TokioSleeper, Duration::from_millis(200)).await;
    let reports = queued_assignment_reports(&mut fixture.manager, &fixture.offer.assignment_id);
    assert_eq!(terminal_count(&reports), 0, "{reports:#?}");
    assert_eq!(
        reported_waits(&reports, &fixture.offer).pop().unwrap().0["release"],
        json!({"resumesFrom": "finish"})
    );
    cancel_assignment(&mut fixture);
    let reports = finished_reports(&mut fixture.manager).await;
    assert_eq!(chosen_outcome(&reports).as_deref(), Some("canceled"));
}

#[tokio::test]
async fn release_wait_retries_storage_before_releasing() {
    let gateway = RecordGateway::new(RecordFault::None);
    let shared = tempfile::tempdir().unwrap();
    let hold = shared.path().join("hold");
    fs::write(&hold, b"").unwrap();
    let mut fixture = handover_fixture(&gateway, RELEASE_WAIT_TREE, shared.path());
    start_record_tree(&mut fixture).await;
    wait_for_record_condition(|| {
        gateway.state.lock().unwrap().kept_run_state().as_deref() == Some("running")
    })
    .await;
    gateway
        .state
        .lock()
        .unwrap()
        .set_fault(RecordFault::Close(usize::MAX));
    fs::remove_file(hold).unwrap();
    wait_for_waiting(&mut fixture).await;
    wait_for_record_condition(|| gateway.state.lock().unwrap().closed_requests > 0).await;
    assert_eq!(
        terminal_count(&queued_assignment_reports(
            &mut fixture.manager,
            &fixture.offer.assignment_id
        )),
        0
    );
    gateway.state.lock().unwrap().set_fault(RecordFault::None);
    let reports = finished_reports(&mut fixture.manager).await;
    assert_eq!(
        encoded_frame(reports.last().unwrap(), &fixture.offer)["type"],
        "execution_released"
    );
    assert_eq!(
        gateway.state.lock().unwrap().kept_run_state().as_deref(),
        Some("waiting")
    );
}

#[tokio::test]
async fn release_wait_applies_a_match_while_its_store_is_unacknowledged() {
    let (acknowledge, pause_commit) = std::sync::mpsc::channel();
    let gateway = RecordGateway::new(RecordFault::HoldRunState("waiting", pause_commit));
    let shared = tempfile::tempdir().unwrap();
    let mut fixture = handover_fixture(&gateway, RELEASE_WAIT_TREE, shared.path());
    start_record_tree(&mut fixture).await;
    wait_for_record_condition(|| {
        gateway.state.lock().unwrap().kept_run_state().as_deref() == Some("waiting")
    })
    .await;
    wait_for_waiting(&mut fixture).await;
    let reports = queued_assignment_reports(&mut fixture.manager, &fixture.offer.assignment_id);
    let wait = reported_waits(&reports, &fixture.offer).pop().unwrap().0;
    let event = wait_event(
        &fixture.offer,
        &format!("external@{}", wait["since"].as_str().unwrap()),
    );
    fixture.manager.handle_run_wait_event(event).unwrap();
    wait_for_reports(&mut fixture.manager, |reports| {
        reports
            .iter()
            .any(|report| matches!(report, ExecutionReport::RunWaitEventApplied { .. }))
    })
    .await;
    acknowledge.send(()).unwrap();
    let reports = finished_reports(&mut fixture.manager).await;
    assert_eq!(chosen_outcome(&reports).as_deref(), Some("landed"));
}

// SC-CLOUDWAIT-2
#[tokio::test]
async fn release_wait_handover_holds_for_a_matched_event() {
    let gateway = RecordGateway::new(RecordFault::None);
    let shared = tempfile::tempdir().unwrap();
    let mut prior = handover_fixture(&gateway, RELEASE_WAIT_TREE, shared.path());
    released_workspace(&mut prior, json!({"resumesFrom": "finish"})).await;
    let mut replacement = handover_fixture(&gateway, RELEASE_WAIT_TREE, shared.path());
    replacement.offer = handover_of(&prior.offer, &[], "hn2");
    drop(prior);
    let workspace = start_record_tree(&mut replacement).await;
    let document = workspace.parent().unwrap().join("private/tree-run.json");
    wait_for_record_condition(|| {
        fs::read(&document)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
            .is_some_and(|reply| {
                reply["command"] == "useful workflow run resume" && reply["outcome"] == "waiting"
            })
    })
    .await;
    wait_for_waiting(&mut replacement).await;
    let reports =
        queued_assignment_reports(&mut replacement.manager, &replacement.offer.assignment_id);
    let wait = reported_waits(&reports, &replacement.offer)
        .pop()
        .unwrap()
        .0;
    let event = wait_event(
        &replacement.offer,
        &format!("external@{}", wait["since"].as_str().unwrap()),
    );
    replacement.manager.handle_run_wait_event(event).unwrap();
    let reports = finished_reports(&mut replacement.manager).await;
    assert_eq!(
        chosen_outcome(&reports).as_deref(),
        Some("landed"),
        "{reports:#?}"
    );
}

// SC-CLOUDWAIT-11
#[tokio::test]
async fn release_wait_handover_replays_the_execution_root_and_uses_the_recorded_event() {
    let gateway = RecordGateway::new(RecordFault::None);
    let shared = tempfile::tempdir().unwrap();
    let mut prior = handover_fixture(&gateway, NEEDS_ROOT, shared.path());
    let (_, prior_wait) = released_workspace(&mut prior, json!({"resumesFrom": "prepare"})).await;
    let since = prior_wait["since"].as_str().unwrap();

    // Step-only progress can still carry the original wait while replay starts.
    let reported_another_wait = |reports: &[ExecutionReport]| {
        reports.iter().any(|report| {
            let ExecutionReport::TreeProgress { progress, .. } = report else {
                return false;
            };
            progress.wait.as_ref().is_some_and(|wait| {
                progress.attempt != 1 || wait.kind != "external" || wait.since != since
            })
        })
    };

    let mut replacement = handover_fixture(&gateway, NEEDS_ROOT, shared.path());
    replacement.offer = handover_of(&prior.offer, &[], "hn2");
    drop(prior);
    start_record_tree(&mut replacement).await;
    wait_for_waiting(&mut replacement).await;
    let reports =
        queued_assignment_reports(&mut replacement.manager, &replacement.offer.assignment_id);
    assert!(!reported_another_wait(&reports), "{reports:#?}");
    assert_eq!(logged_lines(shared.path(), "calls"), ["prepare"]);

    let event = wait_event(&replacement.offer, &format!("external@{since}"));
    replacement.manager.handle_run_wait_event(event).unwrap();
    wait_for_reports(&mut replacement.manager, |reports| {
        terminal_count(reports) > 0 || reported_another_wait(reports)
    })
    .await;
    let reports =
        queued_assignment_reports(&mut replacement.manager, &replacement.offer.assignment_id);
    assert!(!reported_another_wait(&reports), "{reports:#?}");
    let reports = finished_reports(&mut replacement.manager).await;
    assert_eq!(
        chosen_outcome(&reports).as_deref(),
        Some("landed"),
        "{reports:#?}"
    );
    assert_eq!(
        logged_lines(shared.path(), "calls"),
        ["prepare", "prepare", "finish"]
    );
}

// SC-CLOUDWAIT-3
#[tokio::test]
async fn release_wait_retaining_boot_resumes_at_then_on_a_matched_event() {
    let gateway = RecordGateway::new(RecordFault::None);
    let shared = tempfile::tempdir().unwrap();
    let mut fixture = handover_fixture(&gateway, RELEASE_WAIT_TREE, shared.path());
    let (workspace, _) = released_workspace(&mut fixture, json!({"resumesFrom": "finish"})).await;
    let work = shared.path().join("work");
    assert_eq!(fs::read_to_string(&work).unwrap(), "work\n");

    let next = continuation_of(&fixture.offer, BOOT, &workspace, &[], "cn1");
    assert_eq!(start_other(&mut fixture, &next, '6').await, None);
    wait_for_assignment_reports(&mut fixture.manager, &next.assignment_id, |reports| {
        reported_state(reports, "waiting")
    })
    .await;
    let reports = queued_assignment_reports(&mut fixture.manager, &next.assignment_id);
    let wait = reported_waits(&reports, &next).pop().unwrap().0;
    let event = wait_event(
        &next,
        &format!("external@{}", wait["since"].as_str().unwrap()),
    );
    fixture.manager.handle_run_wait_event(event).unwrap();
    let reports = finished_assignment_reports(&mut fixture.manager, &next.assignment_id).await;
    assert_eq!(chosen_outcome(&reports).as_deref(), Some("landed"));
    // Both stages call the same child. Only finish ran after adoption.
    assert_eq!(fs::read_to_string(work).unwrap(), "work\nwork\n");
}

#[tokio::test]
async fn release_wait_retaining_continuation_holds_for_a_control() {
    const APPROVAL: &[TreeFile] = &[
        TreeFile {
            path: "workflow.yaml",
            bytes: br#"schemaVersion: 1
name: review
environmentPassthrough: [SHARED]
outcomes: [landed, failed]
steps:
  review: {kind: workflow, workflow: child.yaml, on: {succeeded: {wait: approval, runner: release, then: finish, onHandBack: review}, failed: exit.failed}}
  finish: {kind: workflow, workflow: child.yaml, on: {succeeded: exit.landed, failed: exit.failed}}
"#,
            executable: false,
        },
        TreeFile {
            path: "child.yaml",
            bytes: RELEASE_WAIT_TREE[1].bytes,
            executable: false,
        },
    ];
    let gateway = RecordGateway::new(RecordFault::None);
    let shared = tempfile::tempdir().unwrap();
    let mut fixture = handover_fixture(&gateway, APPROVAL, shared.path());
    let (workspace, _) = released_workspace(
        &mut fixture,
        json!({"resumesFrom": "finish", "handBackResumesFrom": "review"}),
    )
    .await;
    let next = continuation_of(&fixture.offer, BOOT, &workspace, &[], "cn1");
    assert_eq!(start_other(&mut fixture, &next, '6').await, None);
    wait_for_assignment_reports(&mut fixture.manager, &next.assignment_id, |reports| {
        reported_state(reports, "waiting")
    })
    .await;
    let reports = queued_assignment_reports(&mut fixture.manager, &next.assignment_id);
    let wait = reported_waits(&reports, &next).pop().unwrap().0;
    let control = run_control_for(
        &next,
        CONTROL_ID,
        json!({"kind":"approve","wait":{"kind":"approval","since":wait["since"]}}),
    );
    fixture.manager.handle_run_control(control).unwrap();
    let reports = finished_assignment_reports(&mut fixture.manager, &next.assignment_id).await;
    assert_eq!(
        chosen_outcome(&reports).as_deref(),
        Some("landed"),
        "{reports:#?}"
    );
}

const NESTED_RELEASE_WAIT_ROOT: TreeFile = TreeFile {
    path: "workflow.yaml",
    bytes: br#"schemaVersion: 1
name: nestedReleaseWait
environmentPassthrough: [SHARED]
outcomes: [landed, failed]
steps:
  outer:
    kind: workflow
    workflow: part.yaml
    on: {checked: exit.landed, failed: exit.failed}
"#,
    executable: false,
};

const NESTED_RELEASE_WAIT_PART: TreeFile = TreeFile {
    path: "part.yaml",
    bytes: br#"schemaVersion: 1
environmentPassthrough: [SHARED]
outcomes: [checked, failed]
steps:
  prepare:
    kind: workflow
    workflow: prepare.yaml
    on: {succeeded: work, failed: exit.failed}
  work:
    kind: workflow
    workflow: work.yaml
    on: {succeeded: exit.checked, failed: {wait: repair, runner: release, then: work}}
"#,
    executable: false,
};

const NESTED_RELEASE_WAIT_PREPARE: TreeFile = TreeFile {
    path: "prepare.yaml",
    bytes: br#"schemaVersion: 1
environmentPassthrough: [SHARED]
steps:
  prepare:
    kind: cmd
    workspace: new
    command: {argv: [sh, -ec, 'echo prepare >> "$SHARED/calls"']}
"#,
    executable: false,
};

const NESTED_RELEASE_WAIT_WORK: TreeFile = TreeFile {
    path: "work.yaml",
    bytes: br#"schemaVersion: 1
environmentPassthrough: [SHARED]
steps:
  build:
    kind: cmd
    workspace: new
    command: {argv: [sh, -ec, 'echo work >> "$SHARED/calls"; test -f "$SHARED/fixed"']}
"#,
    executable: false,
};

const NESTED_RELEASE_WAIT_TREE: &[TreeFile] = &[
    NESTED_RELEASE_WAIT_ROOT,
    NESTED_RELEASE_WAIT_PART,
    NESTED_RELEASE_WAIT_PREPARE,
    NESTED_RELEASE_WAIT_WORK,
];

const NESTED_RELEASE_WAIT_FIX_TREE: &[TreeFile] = &[
    NESTED_RELEASE_WAIT_ROOT,
    TreeFile {
        path: "part.yaml",
        bytes: br#"schemaVersion: 1
environmentPassthrough: [SHARED]
outcomes: [checked, failed]
steps:
  prepare:
    kind: workflow
    workflow: prepare.yaml
    on: {succeeded: work, failed: exit.failed}
  work:
    kind: workflow
    workflow: work.yaml
    on: {succeeded: exit.checked, failed: {wait: repair, runner: release, then: fix}}
  fix:
    kind: workflow
    workflow: fix.yaml
    on: {succeeded: work, failed: exit.failed}
"#,
        executable: false,
    },
    NESTED_RELEASE_WAIT_PREPARE,
    NESTED_RELEASE_WAIT_WORK,
    TreeFile {
        path: "fix.yaml",
        bytes: br#"schemaVersion: 1
environmentPassthrough: [SHARED]
steps:
  fix:
    kind: cmd
    workspace: new
    command: {argv: [sh, -ec, 'touch "$SHARED/fix-started"; while test -f "$SHARED/hold-fix"; do sleep 0.05; done; touch "$SHARED/fixed"; echo fix >> "$SHARED/calls"']}
"#,
        executable: false,
    },
];

fn assert_nested_repair_wait(wait: &Value) {
    assert_eq!(wait["kind"], "repair", "{wait}");
    assert_eq!(wait["step"], json!(["outer", "work"]), "{wait}");
}

async fn pending_nested_repair_wait(
    manager: &mut AssignmentManager,
    offer: &AssignmentOffer,
) -> Value {
    wait_for_assignment_reports(manager, &offer.assignment_id, |reports| {
        reported_state(reports, "waiting")
    })
    .await;
    let reports = queued_assignment_reports(manager, &offer.assignment_id);
    assert_eq!(terminal_count(&reports), 0, "{reports:#?}");
    let wait = reported_waits(&reports, offer).pop().unwrap().0;
    assert_nested_repair_wait(&wait);
    assert_eq!(wait["release"], json!({"resumesFrom": "outer"}));
    wait
}

fn send_nested_repair_retry(
    manager: &mut AssignmentManager,
    offer: &AssignmentOffer,
    wait: &Value,
) {
    let control = run_control_for(
        offer,
        CONTROL_ID,
        json!({"kind": "retry", "wait": {"kind": "repair", "since": wait["since"]}}),
    );
    manager.handle_run_control(control).unwrap();
}

fn assert_nested_repair_landed(reports: &[ExecutionReport]) {
    assert_eq!(
        control_applications(reports),
        [applied(CONTROL_ID, "succeeded")]
    );
    assert_eq!(terminal_count(reports), 1, "{reports:#?}");
    assert_eq!(chosen_outcome(reports).as_deref(), Some("landed"));
}

async fn retry_nested_release_wait(
    manager: &mut AssignmentManager,
    offer: &AssignmentOffer,
    shared: &Path,
) {
    let wait = pending_nested_repair_wait(manager, offer).await;
    assert_eq!(logged_lines(shared, "calls"), ["prepare", "work"]);
    fs::write(shared.join("fixed"), b"").unwrap();
    send_nested_repair_retry(manager, offer, &wait);
    let reports = finished_assignment_reports(manager, &offer.assignment_id).await;
    assert_nested_repair_landed(&reports);
}

async fn retry_nested_release_wait_into_fix(
    manager: &mut AssignmentManager,
    offer: &AssignmentOffer,
    shared: &Path,
) {
    let wait = pending_nested_repair_wait(manager, offer).await;
    assert_eq!(logged_lines(shared, "calls"), ["prepare", "work"]);
    send_nested_repair_retry(manager, offer, &wait);
    let waiting_reports = |reports: &[ExecutionReport]| {
        reports
            .iter()
            .filter(|report| {
                matches!(
                    report,
                    ExecutionReport::TreeProgress { progress, steps_only: false, .. }
                        if progress.wait.is_some()
                )
            })
            .count()
    };
    wait_for_assignment_reports(manager, &offer.assignment_id, |reports| {
        terminal_count(reports) > 0 || waiting_reports(reports) > 1
    })
    .await;
    let reports = queued_assignment_reports(manager, &offer.assignment_id);
    assert_eq!(waiting_reports(&reports), 1, "{reports:#?}");
    let reports = finished_assignment_reports(manager, &offer.assignment_id).await;
    assert_nested_repair_landed(&reports);
}

// SC-CLOUDWAIT-7
#[tokio::test]
async fn release_wait_in_a_nested_workflow_continues_in_place_on_the_retaining_boot() {
    let gateway = RecordGateway::new(RecordFault::None);
    let shared = tempfile::tempdir().unwrap();
    let mut fixture = handover_fixture(&gateway, NESTED_RELEASE_WAIT_TREE, shared.path());
    let (workspace, wait) = released_workspace(&mut fixture, json!({"resumesFrom": "outer"})).await;
    assert_nested_repair_wait(&wait);

    let next = continuation_of(&fixture.offer, BOOT, &workspace, &[], "cn1");
    assert_eq!(start_other(&mut fixture, &next, '6').await, None);
    retry_nested_release_wait(&mut fixture.manager, &next, shared.path()).await;
    assert_eq!(
        logged_lines(shared.path(), "calls"),
        ["prepare", "work", "work"]
    );
}

// SC-CLOUDWAIT-7
#[tokio::test]
async fn release_wait_in_a_nested_workflow_retries_at_the_recorded_stage_on_handover() {
    let gateway = RecordGateway::new(RecordFault::None);
    let shared = tempfile::tempdir().unwrap();
    let mut prior = handover_fixture(&gateway, NESTED_RELEASE_WAIT_TREE, shared.path());
    let (_, wait) = released_workspace(&mut prior, json!({"resumesFrom": "outer"})).await;
    assert_nested_repair_wait(&wait);
    assert_eq!(
        gateway.state.lock().unwrap().kept_run_state().as_deref(),
        Some("waiting")
    );

    let mut replacement = handover_fixture(&gateway, NESTED_RELEASE_WAIT_TREE, shared.path());
    replacement.offer = handover_of(&prior.offer, &[], "hn2");
    drop(prior);
    start_record_tree(&mut replacement).await;
    retry_nested_release_wait(&mut replacement.manager, &replacement.offer, shared.path()).await;
    assert_eq!(
        logged_lines(shared.path(), "calls"),
        ["prepare", "work", "work"]
    );
}

// SC-CLOUDWAIT-7
#[tokio::test]
async fn release_wait_in_a_nested_workflow_continues_when_a_stage_needs_the_execution_root() {
    const NEEDS_ROOT: &[TreeFile] = &[
        NESTED_RELEASE_WAIT_ROOT,
        NESTED_RELEASE_WAIT_PART,
        NESTED_RELEASE_WAIT_PREPARE,
        TreeFile {
            path: "work.yaml",
            bytes: br#"schemaVersion: 1
environmentPassthrough: [SHARED]
steps:
  build:
    kind: cmd
    command: {argv: [sh, -ec, 'echo work >> "$SHARED/calls"; test -f "$SHARED/fixed"']}
"#,
            executable: false,
        },
    ];
    let gateway = RecordGateway::new(RecordFault::None);
    let shared = tempfile::tempdir().unwrap();
    let mut fixture = handover_fixture(&gateway, NEEDS_ROOT, shared.path());
    let (workspace, wait) = released_workspace(&mut fixture, json!({"resumesFrom": "outer"})).await;
    assert_nested_repair_wait(&wait);

    let next = continuation_of(&fixture.offer, BOOT, &workspace, &[], "cn1");
    assert_eq!(start_other(&mut fixture, &next, '6').await, None);
    retry_nested_release_wait(&mut fixture.manager, &next, shared.path()).await;
    assert_eq!(
        logged_lines(shared.path(), "calls"),
        ["prepare", "work", "work"]
    );
}

// SC-CLOUDWAIT-8
#[tokio::test]
async fn release_wait_in_a_nested_workflow_continues_at_fix_on_the_retaining_boot() {
    let gateway = RecordGateway::new(RecordFault::None);
    let shared = tempfile::tempdir().unwrap();
    let mut fixture = handover_fixture(&gateway, NESTED_RELEASE_WAIT_FIX_TREE, shared.path());
    let (workspace, wait) = released_workspace(&mut fixture, json!({"resumesFrom": "outer"})).await;
    assert_nested_repair_wait(&wait);

    let next = continuation_of(&fixture.offer, BOOT, &workspace, &[], "cn1");
    assert_eq!(start_other(&mut fixture, &next, '6').await, None);
    retry_nested_release_wait_into_fix(&mut fixture.manager, &next, shared.path()).await;
    assert_eq!(
        logged_lines(shared.path(), "calls"),
        ["prepare", "work", "fix", "work"]
    );
}

// SC-CLOUDWAIT-8
#[tokio::test]
async fn release_wait_in_a_nested_workflow_continues_at_fix_after_restoring_the_wait_on_handover() {
    let gateway = RecordGateway::new(RecordFault::None);
    let shared = tempfile::tempdir().unwrap();
    let mut prior = handover_fixture(&gateway, NESTED_RELEASE_WAIT_FIX_TREE, shared.path());
    let (_, wait) = released_workspace(&mut prior, json!({"resumesFrom": "outer"})).await;
    assert_nested_repair_wait(&wait);

    let mut replacement = handover_fixture(&gateway, NESTED_RELEASE_WAIT_FIX_TREE, shared.path());
    replacement.offer = handover_of(&prior.offer, &[], "hn2");
    drop(prior);
    start_record_tree(&mut replacement).await;
    retry_nested_release_wait_into_fix(&mut replacement.manager, &replacement.offer, shared.path())
        .await;
    assert_eq!(
        logged_lines(shared.path(), "calls"),
        ["prepare", "work", "fix", "work"]
    );
}

// SC-CLOUDWAIT-9
#[tokio::test]
async fn release_wait_in_a_nested_workflow_uses_the_recorded_retry_on_a_second_handover() {
    let gateway = RecordGateway::new(RecordFault::None);
    let shared = tempfile::tempdir().unwrap();
    let mut prior = handover_fixture(&gateway, NESTED_RELEASE_WAIT_FIX_TREE, shared.path());
    let (_, wait) = released_workspace(&mut prior, json!({"resumesFrom": "outer"})).await;
    assert_nested_repair_wait(&wait);

    let mut replacement = handover_fixture(&gateway, NESTED_RELEASE_WAIT_FIX_TREE, shared.path());
    replacement.offer = handover_of(&prior.offer, &[], "hn2");
    drop(prior);
    start_record_tree(&mut replacement).await;
    let wait = pending_nested_repair_wait(&mut replacement.manager, &replacement.offer).await;
    let hold = shared.path().join("hold-fix");
    let fix_started = shared.path().join("fix-started");
    fs::write(&hold, b"").unwrap();
    send_nested_repair_retry(&mut replacement.manager, &replacement.offer, &wait);
    wait_for_record_condition(|| {
        fix_started.exists()
            && gateway
                .state
                .lock()
                .unwrap()
                .kept_json("run.json")
                .is_some_and(|record| record["attempts"] == 2)
    })
    .await;
    assert_eq!(logged_lines(shared.path(), "calls"), ["prepare", "work"]);
    assert!(!shared.path().join("fixed").exists());
    lose_recovery_runner(&mut replacement).await;
    fs::remove_file(hold).unwrap();

    let mut final_runner = handover_fixture(&gateway, NESTED_RELEASE_WAIT_FIX_TREE, shared.path());
    final_runner.offer = handover_of(&replacement.offer, &[], "hn3");
    drop(replacement);
    start_record_tree(&mut final_runner).await;
    wait_for_assignment_reports(
        &mut final_runner.manager,
        &final_runner.offer.assignment_id,
        |reports| {
            terminal_count(reports) > 0 || !reported_waits(reports, &final_runner.offer).is_empty()
        },
    )
    .await;
    let reports =
        queued_assignment_reports(&mut final_runner.manager, &final_runner.offer.assignment_id);
    assert!(
        reported_waits(&reports, &final_runner.offer).is_empty(),
        "{reports:#?}"
    );
    let reports =
        finished_assignment_reports(&mut final_runner.manager, &final_runner.offer.assignment_id)
            .await;
    assert_eq!(terminal_count(&reports), 1, "{reports:#?}");
    assert_eq!(chosen_outcome(&reports).as_deref(), Some("landed"));
    assert_eq!(
        logged_lines(shared.path(), "calls"),
        ["prepare", "work", "fix", "work"]
    );
}

// SC-CLOUDWAIT-1
#[tokio::test]
async fn cloud_event_for_the_current_wait_is_applied_once_and_the_run_resumes() {
    let mut fixture = cloud_wait_fixture();
    start(&mut fixture).await;
    wait_for_waiting(&mut fixture).await;
    let reports = queued_assignment_reports(&mut fixture.manager, &fixture.offer.assignment_id);
    let waits = reported_waits(&reports, &fixture.offer);
    let wait = &waits.first().expect("waiting progress").0;
    assert_eq!(
        wait["accepts"],
        json!({"source":"cloud","event":"run.ended","runId":"run_01k0z6r1w8f4jy2m7q9v3x5abt","outcome":"ok"})
    );
    assert!(wait.get("release").is_none());
    crate::service::Sleeper::sleep(&crate::service::TokioSleeper, Duration::from_millis(200)).await;
    assert_eq!(resumes(&fixture.log), 0);

    let effect = wait_event(&fixture.offer, &format!("external@{WAIT_SINCE}"));
    let event = serde_json::to_value(&effect.event).unwrap();
    fixture
        .manager
        .handle_run_wait_event(effect.clone())
        .unwrap();
    fixture.manager.handle_run_wait_event(effect).unwrap();
    let reports =
        finished_assignment_reports(&mut fixture.manager, &fixture.offer.assignment_id).await;
    assert_eq!(logged_json(&fixture.log, "run-event.json"), event);
    assert_eq!(order(&fixture.log), ["deliver", "resume"]);
    let applications = reports
        .iter()
        .map(|report| encoded_frame(report, &fixture.offer))
        .filter(|frame| frame["type"] == "run_wait_event_applied")
        .collect::<Vec<_>>();
    assert_eq!(applications.len(), 1);
    assert_eq!(applications[0]["payload"]["delivery"], event["delivery"]);
    assert_eq!(applications[0]["payload"]["outcome"], "applied");
    assert_eq!(chosen_outcome(&reports).as_deref(), Some("landed"));
}

#[tokio::test]
async fn control_for_the_current_wait_is_applied_once_and_the_run_resumes() {
    let mut fixture = control_wait_fixture("answer", &[]);
    start(&mut fixture).await;
    wait_for_waiting(&mut fixture).await;
    // Ten held-wait intervals pass without an evaluation.
    crate::service::Sleeper::sleep(&crate::service::TokioSleeper, Duration::from_millis(200)).await;
    assert_eq!(resumes(&fixture.log), 0);

    let answer = json!({
        "kind": "answer",
        "wait": {"kind": "answer", "since": WAIT_SINCE},
        "answers": [
            {"question": "scope", "text": "Only the API."},
            {"question": "2", "text": "- Yes."},
        ],
    });
    // A redelivered effect carries the same control, which is applied once.
    send_control(&mut fixture, CONTROL_ID, answer.clone());
    send_control(&mut fixture, CONTROL_ID, answer);
    let reports = finished_reports(&mut fixture.manager).await;

    let commands = logged_lines(&fixture.log, "control.args");
    assert_eq!(commands.len(), 2, "{commands:#?}");
    // Each value travels inside its option's own argument, so text that begins with a
    // hyphen is the option's value and never read as another option.
    for (command, answered) in commands.iter().zip([
        " --question=scope --text=Only the API. --record-only --json",
        " --question=2 --text=- Yes. --record-only --json",
    ]) {
        assert!(command.starts_with("workflow run answer "), "{command}");
        assert!(
            command.ends_with(&format!("/runs/run_01k0z6r1w8f4jy2m7q9v3x5loc{answered}")),
            "{command}"
        );
    }
    assert_eq!(order(&fixture.log), ["answer", "answer", "resume"]);
    assert_eq!(
        control_applications(&reports),
        [applied(CONTROL_ID, "recorded")]
    );
    // The resumed run lands under the same assignment, its application reported first.
    let application = reports
        .iter()
        .position(|report| matches!(report, ExecutionReport::RunControlApplied { .. }));
    assert!(application < reports.iter().position(ExecutionReport::is_terminal));
    assert_eq!(resumes(&fixture.log), 1);
    assert_eq!(terminal_count(&reports), 1);
    assert_eq!(chosen_outcome(&reports).as_deref(), Some("landed"));
}

#[tokio::test]
async fn cloud_event_naming_another_wait_is_skipped_and_runs_nothing() {
    let mut fixture = cloud_wait_fixture();
    start(&mut fixture).await;
    wait_for_waiting(&mut fixture).await;
    let effect = wait_event(&fixture.offer, "external@2026-07-23T00:00:04Z");
    fixture.manager.handle_run_wait_event(effect).unwrap();
    wait_for_reports(&mut fixture.manager, |reports| {
        reports.iter().any(|report| {
            let frame = encoded_frame(report, &fixture.offer);
            frame["type"] == "run_wait_event_applied"
                && frame["payload"]["outcome"] == "skipped"
                && frame["payload"]["code"] == "wait_not_current"
        })
    })
    .await;
    assert!(order(&fixture.log).is_empty());
    cancel_assignment(&mut fixture);
    finished_reports(&mut fixture.manager).await;
}

#[tokio::test]
async fn control_naming_another_wait_is_skipped_and_runs_nothing() {
    let mut fixture = control_wait_fixture("approval", &[]);
    start(&mut fixture).await;
    wait_for_waiting(&mut fixture).await;
    send_control(
        &mut fixture,
        CONTROL_ID,
        json!({"kind": "approve", "wait": {"kind": "approval", "since": "2026-07-23T00:00:04Z"}}),
    );
    wait_for_reports(&mut fixture.manager, |reports| {
        !control_applications(reports).is_empty()
    })
    .await;
    cancel_assignment(&mut fixture);
    let reports = finished_reports(&mut fixture.manager).await;

    assert_eq!(
        control_applications(&reports),
        [RunControlApplication {
            control_id: CONTROL_ID.to_owned(),
            outcome: RunControlOutcome::Skipped(RunControlSkip::WaitNotCurrent),
        }]
    );
    assert!(!fixture.log.join("control.args").exists());
    assert_eq!(resumes(&fixture.log), 0);
    assert_eq!(chosen_outcome(&reports).as_deref(), Some("canceled"));
}

// A hand-back's notes are one argument with their option, so notes that open with a list
// hyphen reach `hand-back` as its notes.
#[tokio::test]
async fn hand_back_control_carries_notes_that_begin_with_a_hyphen() {
    let mut fixture = control_wait_fixture("approval", &[]);
    start(&mut fixture).await;
    wait_for_waiting(&mut fixture).await;
    let mut control = resolving("hand_back", "approval");
    control["notes"] = json!("- split the migration");
    send_control(&mut fixture, CONTROL_ID, control);
    let reports = finished_reports(&mut fixture.manager).await;

    let commands = logged_lines(&fixture.log, "control.args");
    assert_eq!(commands.len(), 1, "{commands:#?}");
    assert!(commands[0].starts_with("workflow run hand-back "));
    assert!(
        commands[0]
            .ends_with("/runs/run_01k0z6r1w8f4jy2m7q9v3x5loc --notes=- split the migration --record-only --json"),
        "{}",
        commands[0]
    );
    assert_eq!(
        control_applications(&reports),
        [applied(CONTROL_ID, "recorded")]
    );
}

#[tokio::test]
async fn refused_control_reports_the_runtime_code_and_the_run_keeps_waiting() {
    let mut fixture = control_wait_fixture("answer", &[("TREE_TEST_CONTROL", "refuse")]);
    start(&mut fixture).await;
    wait_for_waiting(&mut fixture).await;
    send_control(
        &mut fixture,
        CONTROL_ID,
        json!({
            "kind": "answer",
            "wait": {"kind": "answer", "since": WAIT_SINCE},
            "answers": [
                {"question": "unknown", "text": "Only the API."},
                {"question": "2", "text": "Yes."},
            ],
        }),
    );
    wait_for_reports(&mut fixture.manager, |reports| {
        !control_applications(reports).is_empty()
    })
    .await;
    // The wait stays in place, its later answers unsent and no evaluation run.
    crate::service::Sleeper::sleep(&crate::service::TokioSleeper, Duration::from_millis(100)).await;
    assert_eq!(resumes(&fixture.log), 0);
    assert_eq!(logged_lines(&fixture.log, "control.args").len(), 1);
    cancel_assignment(&mut fixture);
    let reports = finished_reports(&mut fixture.manager).await;

    assert_eq!(
        control_applications(&reports),
        [RunControlApplication {
            control_id: CONTROL_ID.to_owned(),
            outcome: RunControlOutcome::Refused {
                code: "question_unknown".to_owned(),
            },
        }]
    );
    assert_eq!(chosen_outcome(&reports).as_deref(), Some("canceled"));
}

/// The bound the control tests that hang hold their control command to.
const HANGING_CONTROL_BOUND: Duration = Duration::from_secs(1);

/// The run's log, `tree-run.log`, beside the fixture's published tree.
fn run_log(fixture: &Fixture) -> String {
    let publish = logged_lines(&fixture.log, "publish.args");
    let private = Path::new(&publish[3]).parent().unwrap().to_owned();
    read_run_log(&private)
}

/// The run's log, `tree-run.log`, in the private directory `private`.
fn read_run_log(private: &Path) -> String {
    String::from_utf8_lossy(&fs::read(private.join("tree-run.log")).unwrap()).into_owned()
}

/// The lines of the run's log `log` that name the failure `code`.
fn failure_lines(log: &str, code: &str) -> Vec<String> {
    log.lines()
        .filter(|line| line.contains(code))
        .map(str::to_owned)
        .collect()
}

// A control command that recorded its control for the run's current wait and then
// outlived its bound is reported by the control it recorded, `applied` `recorded`, and
// the run resumes as after any applied control.
#[tokio::test]
async fn control_that_recorded_and_then_outlived_its_bound_is_applied_and_the_run_resumes() {
    let mut fixture = control_wait_fixture_bounded(
        "approval",
        &[("TREE_TEST_CONTROL", "record_hang")],
        HANGING_CONTROL_BOUND,
    );
    start(&mut fixture).await;
    wait_for_waiting(&mut fixture).await;
    send_control(&mut fixture, CONTROL_ID, resolving("approve", "approval"));
    let reports = finished_reports(&mut fixture.manager).await;

    assert_eq!(
        control_applications(&reports),
        [applied(CONTROL_ID, "recorded")]
    );
    assert_recorded_only_approval(&fixture.log);
    assert_eq!(order(&fixture.log), ["approve", "resume"]);
    assert_eq!(terminal_count(&reports), 1);
    assert_eq!(chosen_outcome(&reports).as_deref(), Some("landed"));
}

// A control command that outlived its bound without recording its control is refused
// `control_command_failed`, the run's log naming the class `timeout`, and the run keeps
// waiting.
#[tokio::test]
async fn control_that_outlived_its_bound_unrecorded_is_refused_and_its_class_logged() {
    let mut fixture = control_wait_fixture_bounded(
        "approval",
        &[("TREE_TEST_CONTROL", "hang")],
        HANGING_CONTROL_BOUND,
    );
    start(&mut fixture).await;
    wait_for_waiting(&mut fixture).await;
    send_control(&mut fixture, CONTROL_ID, resolving("approve", "approval"));
    wait_for_reports(&mut fixture.manager, |reports| {
        !control_applications(reports).is_empty()
    })
    .await;
    let failed = failure_lines(&run_log(&fixture), "control_command_failed");
    assert_eq!(failed.len(), 1, "{failed:#?}");
    assert!(failed[0].contains("class=timeout"), "{}", failed[0]);
    // A command killed at its bound ended without an I/O error to name.
    assert!(!failed[0].contains("kind="), "{}", failed[0]);
    // The run's controls were read and hold no such control: no read failed.
    assert!(!failed[0].contains("controls_read="), "{}", failed[0]);
    assert_recorded_only_approval(&fixture.log);
    assert_eq!(resumes(&fixture.log), 0);
    cancel_assignment(&mut fixture);
    let reports = finished_reports(&mut fixture.manager).await;

    assert_eq!(
        control_applications(&reports),
        [RunControlApplication {
            control_id: CONTROL_ID.to_owned(),
            outcome: RunControlOutcome::Refused {
                code: "control_command_failed".to_owned(),
            },
        }]
    );
    assert_eq!(order(&fixture.log), ["approve"]);
    assert_eq!(chosen_outcome(&reports).as_deref(), Some("canceled"));
}

// When the run's controls cannot be read to tell whether a control command that outlived
// its bound or printed no outcome recorded its control, the control is refused
// `control_command_failed` and left unapplied, and the run's log names the failed read's
// class beside the command's.
#[tokio::test]
async fn control_whose_controls_cannot_be_read_is_refused_and_the_read_class_logged() {
    // A stray file under `controls/` that is not a control event.
    let stray: fn(&Path) = |log| {
        stage(
            log,
            "create",
            "controls",
            "0001-approve.json",
            b"not a control\n",
        );
    };
    // A `controls` that is a regular file, not a directory.
    let misplaced: fn(&Path) = |log| stage(log, "create", "", "controls", b"");
    // A control file that is a symbolic link, which the read does not follow.
    let linked: fn(&Path) = |log| {
        let controls = log.join("stages/create/controls");
        fs::create_dir_all(&controls).unwrap();
        std::os::unix::fs::symlink(log.join("absent.json"), controls.join("0001-approve.json"))
            .unwrap();
    };
    let cases = [
        (
            "hang",
            stray,
            &["class=timeout", "controls_read=control_event_invalid"][..],
        ),
        (
            "silent",
            misplaced,
            &["class=no_document", "controls_read=controls_layout_invalid"],
        ),
        (
            "silent",
            linked,
            &[
                "class=no_document",
                "controls_read=controls_file_unavailable",
                "controls_read_kind=",
            ],
        ),
    ];
    for (word, staged, fields) in cases {
        let mut fixture = control_wait_fixture_bounded(
            "approval",
            &[("TREE_TEST_CONTROL", word)],
            HANGING_CONTROL_BOUND,
        );
        staged(&fixture.log);
        start(&mut fixture).await;
        wait_for_waiting(&mut fixture).await;
        send_control(&mut fixture, CONTROL_ID, resolving("approve", "approval"));
        wait_for_reports(&mut fixture.manager, |reports| {
            !control_applications(reports).is_empty()
        })
        .await;
        let failed = failure_lines(&run_log(&fixture), "control_command_failed");
        assert_eq!(failed.len(), 1, "{word} {fields:?}: {failed:#?}");
        for field in fields {
            assert!(failed[0].contains(field), "{field}: {}", failed[0]);
        }
        assert_recorded_only_approval(&fixture.log);
        assert_eq!(resumes(&fixture.log), 0);
        cancel_assignment(&mut fixture);
        let reports = finished_reports(&mut fixture.manager).await;

        assert_eq!(
            control_applications(&reports),
            [RunControlApplication {
                control_id: CONTROL_ID.to_owned(),
                outcome: RunControlOutcome::Refused {
                    code: "control_command_failed".to_owned(),
                },
            }]
        );
        assert_eq!(order(&fixture.log), ["approve"]);
    }
}

#[tokio::test]
async fn retry_control_continues_the_run_itself() {
    let mut fixture = control_wait_fixture("repair", &[]);
    start(&mut fixture).await;
    wait_for_waiting(&mut fixture).await;
    send_control(&mut fixture, CONTROL_ID, resolving("retry", "repair"));
    let reports = finished_reports(&mut fixture.manager).await;

    let commands = logged_lines(&fixture.log, "control.args");
    assert_eq!(commands.len(), 1);
    assert!(commands[0].starts_with("workflow run retry "));
    assert!(commands[0].ends_with("/runs/run_01k0z6r1w8f4jy2m7q9v3x5loc --json"));
    // The retry continued the run; no `resume` followed it.
    assert_eq!(order(&fixture.log), ["retry"]);
    assert_eq!(
        control_applications(&reports),
        [applied(CONTROL_ID, "succeeded")]
    );
    assert_eq!(terminal_count(&reports), 1);
    assert_eq!(chosen_outcome(&reports).as_deref(), Some("landed"));
}

async fn reports_after_immediate_repair_retry(exit_steps: Vec<Value>) -> Vec<ExecutionReport> {
    let mut fixture = control_wait_fixture_tuned("repair", &[], |dependencies| {
        // The retry exits before any record poll beside the command can see attempt 2 running.
        dependencies.with_resume_intervals(ResumeIntervals {
            record: Duration::from_secs(3600),
            ..TEST_INTERVALS
        })
    });
    stage_state(&fixture.log, "landed", "", &[(2, exit_steps)]);
    start(&mut fixture).await;
    wait_for_waiting(&mut fixture).await;
    send_control(&mut fixture, CONTROL_ID, resolving("retry", "repair"));
    finished_reports(&mut fixture.manager).await
}

#[tokio::test]
async fn retry_control_that_exits_immediately_clears_the_wait_before_finish() {
    let reports = reports_after_immediate_repair_retry(vec![]).await;

    assert_eq!(terminal_count(&reports), 1);
    assert_eq!(chosen_outcome(&reports).as_deref(), Some("landed"));
    let roots = progress(&reports);
    let (_, attempt, state, position) = roots.last().expect("expected a progress report");
    assert_eq!((*attempt, *state, position), (2, "running", &json!([])));
}

#[tokio::test]
async fn retry_control_that_exits_immediately_reports_changed_steps_without_the_wait() {
    let reports = reports_after_immediate_repair_retry(vec![step("merge", "succeeded")]).await;

    let frames = step_frames(&reports);
    let (sequence, steps) = frames.last().expect("expected a progress report");
    assert_eq!(steps, &[observed(json!([]), 2, "merge", "succeeded")]);
    let roots = progress(&reports);
    assert_eq!(roots.last(), Some(&(*sequence, 2, "running", json!([]))));
}

// A Cloud `retry` naming a held `host` wait is applied with `workflow run retry`, which
// continues the run itself; no `resume` follows it.
#[tokio::test]
async fn retry_control_continues_a_run_waiting_for_its_host() {
    let fixture = fixture_with(
        TREE_DIGEST,
        "waiting",
        "null",
        &[
            ("TREE_TEST_WAIT_KIND", "host"),
            ("TREE_TEST_WAIT_SOURCE", "host"),
            ("TREE_TEST_RESUMES", "gated continue"),
        ],
    );
    retry_held_wait(fixture, "host").await;
}

#[tokio::test]
async fn retry_control_continues_a_run_waiting_for_a_credential() {
    retry_held_wait(credential_wait_fixture("gated continue"), "credential").await;
}

async fn retry_held_wait(mut fixture: Fixture, kind: &str) {
    let reports = retry_during_held_wait(&mut fixture, kind).await;

    let commands = logged_lines(&fixture.log, "control.args");
    assert_eq!(commands.len(), 1);
    assert!(commands[0].starts_with("workflow run retry "));
    assert!(commands[0].ends_with("/runs/run_01k0z6r1w8f4jy2m7q9v3x5loc --json"));
    assert_eq!(order(&fixture.log), ["resume", "retry"]);
    assert_eq!(
        control_applications(&reports),
        [applied(CONTROL_ID, "succeeded")]
    );
    assert_eq!(terminal_count(&reports), 1);
    assert_eq!(chosen_outcome(&reports).as_deref(), Some("landed"));
}

async fn retry_during_held_wait(fixture: &mut Fixture, kind: &str) -> Vec<ExecutionReport> {
    fs::write(fixture.log.join("gate"), b"").unwrap();
    fs::write(fixture.log.join("proceed"), b"").unwrap();
    start(fixture).await;
    wait_for_waiting(fixture).await;
    crate::service::test_support::with_watchdog(poll_resumes_while(&fixture.log, |resumed| {
        resumed == 0
    }))
    .await
    .expect("the held wait was not evaluated");
    // The control waits for the pause after the evaluation, which holds the wait.
    send_control(fixture, CONTROL_ID, resolving("retry", kind));
    fs::remove_file(fixture.log.join("gate")).unwrap();
    finished_reports(&mut fixture.manager).await
}

#[tokio::test]
async fn rejected_retry_at_a_held_wait_for_a_credential_is_refused_and_the_run_lands() {
    let mut fixture = credential_wait_fixture("gated refuse continue");
    let reports = retry_during_held_wait(&mut fixture, "credential").await;

    assert_refused_retry_landed(&reports);
    assert_eq!(order(&fixture.log), ["resume", "retry", "resume"]);
}

#[tokio::test]
async fn rejected_retry_at_a_held_wait_for_a_control_is_refused_and_the_run_lands() {
    let mut fixture = control_wait_fixture("repair", &[("TREE_TEST_RESUMES", "refuse continue")]);
    start(&mut fixture).await;
    wait_for_waiting(&mut fixture).await;
    send_control(&mut fixture, CONTROL_ID, resolving("retry", "repair"));
    let reports = finished_reports(&mut fixture.manager).await;

    assert_refused_retry_landed(&reports);
    assert_eq!(order(&fixture.log), ["retry", "resume"]);
}

fn assert_refused_retry_landed(reports: &[ExecutionReport]) {
    assert_eq!(
        control_applications(reports),
        [refused(CONTROL_ID, "continuation_nodes_unsatisfied")]
    );
    assert_landed_without_aborting(reports);
}

#[tokio::test]
async fn rejected_evaluations_of_a_held_wait_without_a_control_retry_until_the_run_lands() {
    let mut fixture = credential_wait_fixture("refuse refuse continue");
    fs::write(fixture.log.join("proceed"), b"").unwrap();
    let reports = execute(&mut fixture).await;

    assert_landed_without_aborting(&reports);
    assert_eq!(resumes(&fixture.log), 3);
}

fn assert_landed_without_aborting(reports: &[ExecutionReport]) {
    assert!(
        reports
            .iter()
            .all(|report| !matches!(report, ExecutionReport::Aborted { .. })),
        "{reports:#?}"
    );
    assert_eq!(terminal_count(reports), 1);
    assert_eq!(chosen_outcome(reports).as_deref(), Some("landed"));
}

#[tokio::test]
async fn unanswered_resume_of_a_held_wait_aborts_the_run() {
    let mut fixture = credential_wait_fixture("silent");
    let reports = execute(&mut fixture).await;

    assert_eq!(resumes(&fixture.log), 1);
    assert!(
        matches!(
            reports.last(),
            Some(ExecutionReport::Aborted { reason, .. }) if reason == "runner_internal_failure"
        ),
        "{reports:#?}"
    );
    assert_eq!(terminal_count(&reports), 1);
}

#[tokio::test]
async fn stop_control_while_a_process_runs_is_applied_beside_it() {
    let mut fixture = fixture(TREE_DIGEST, "cancellable", "null");
    start(&mut fixture).await;
    wait_for_reports(&mut fixture.manager, |reports| {
        progress(reports)
            .iter()
            .any(|(_, _, state, _)| *state == "running")
    })
    .await;
    send_control(
        &mut fixture,
        CONTROL_ID,
        json!({"kind": "stop", "before": "review"}),
    );
    wait_for_reports(&mut fixture.manager, |reports| {
        !control_applications(reports).is_empty()
    })
    .await;
    // `create` still runs: nothing has cancelled it.
    assert!(!fixture.log.join("cancelled").exists());
    let stop = logged_lines(&fixture.log, "stop.args");
    assert_eq!(stop[..3], ["workflow", "run", "pause"]);
    assert_eq!(
        stop[4..],
        [
            "--before=review",
            "--reason=Stopped by a Cloud control",
            "--json"
        ]
    );
    cancel_assignment(&mut fixture);
    let reports = finished_reports(&mut fixture.manager).await;

    assert_eq!(
        control_applications(&reports),
        [applied(CONTROL_ID, "recorded")]
    );
    assert_eq!(chosen_outcome(&reports).as_deref(), Some("canceled"));
}

/// The arguments the runner gave the injected `useful` to cancel the home's run, checked to be
/// `workflow run cancel RUN --control=cancel --json`.
fn cancel_arguments(log: &Path) -> Vec<String> {
    let cancel = logged_lines(log, "cancel.args");
    assert_eq!(cancel[..3], ["workflow", "run", "cancel"], "{cancel:#?}");
    assert_eq!(cancel[4..], ["--control=cancel", "--json"], "{cancel:#?}");
    cancel
}

/// The outcome write the injected `useful`'s `run cancel --control=withdraw` leaves in the
/// run's `mirror/`.
fn withdrawn_write() -> Value {
    mirror_write(
        "outcome",
        json!({"kind": "state", "state": "Todo", "binding": "todoState"}),
        "written",
        json!({}),
    )
}

fn refused(id: &str, code: &str) -> RunControlApplication {
    RunControlApplication {
        control_id: id.to_owned(),
        outcome: RunControlOutcome::Refused {
            code: code.to_owned(),
        },
    }
}

// A withdrawal on a run waiting on a wait only a control resolves runs
// `useful workflow run cancel --control=withdraw` under the run's environment, which ends the
// run; no resume follows, and the exit reports the withdrawal with the command's outcome
// write and the release it confirms. Cloud does not yet accept this `cancelled` finish, which
// it did not request (AUTO-665): the run's `state` reads `interrupted` once the assignment
// expires. This pins what the runner sends.
#[tokio::test]
async fn withdraw_control_on_a_waiting_run_ends_it_withdrawn_without_a_resume() {
    let mut fixture = control_wait_fixture("approval", &[]);
    start(&mut fixture).await;
    wait_for_waiting(&mut fixture).await;
    send_control(&mut fixture, CONTROL_ID, json!({"kind": "withdraw"}));
    let reports = finished_reports(&mut fixture.manager).await;

    let commands = logged_lines(&fixture.log, "withdraw.args");
    assert_eq!(commands.len(), 1, "{commands:#?}");
    assert!(
        commands[0].starts_with("workflow run cancel "),
        "{}",
        commands[0]
    );
    assert!(
        commands[0].ends_with("/runs/run_01k0z6r1w8f4jy2m7q9v3x5loc --control=withdraw --json"),
        "{}",
        commands[0]
    );
    // The command runs under the run's environment, as the run's other commands do.
    let environment = logged_lines(&fixture.log, "withdraw.env");
    assert!(environment.contains(&"GITHUB_TOKEN=daemon-github-token".to_owned()));
    assert!(
        environment
            .iter()
            .any(|line| line.starts_with("USEFUL_HOME="))
    );
    assert_eq!(
        control_applications(&reports),
        [applied(CONTROL_ID, "withdrawn")]
    );
    assert_eq!(resumes(&fixture.log), 0);
    assert_eq!(order(&fixture.log), ["withdraw"]);
    assert_eq!(terminal_count(&reports), 1);
    let roots = progress(&reports);
    let (_, attempt, state, _) = roots.last().expect("expected a progress report");
    assert_eq!((*attempt, *state), (1, "waiting"));
    let Some(ExecutionReport::TreeFinished { outcome, exit, .. }) = reports.last() else {
        panic!("expected a tree finish: {reports:#?}");
    };
    assert_eq!(outcome["outcome"], "cancelled");
    assert_eq!(
        exit,
        &TreeExit {
            chosen_outcome: Some("withdrawn".to_owned()),
            mirror: vec![mirror_result(withdrawn_write())],
            claim_release: true,
            exports: Vec::new(),
        }
    );
}

// Beside a running process a withdrawal is recorded for it, `applied` `recorded`; nothing
// cancels the process, and the loop ends on the exit of the process that honored the
// withdrawal.
#[tokio::test]
async fn withdraw_control_while_a_process_runs_is_recorded_and_ends_with_its_exit() {
    let mut fixture = fixture_with(
        TREE_DIGEST,
        "cancellable",
        "null",
        &[("TREE_TEST_WITHDRAWS", "recorded")],
    );
    start(&mut fixture).await;
    wait_for_reports(&mut fixture.manager, |reports| {
        progress(reports)
            .iter()
            .any(|(_, _, state, _)| *state == "running")
    })
    .await;
    send_control(&mut fixture, CONTROL_ID, json!({"kind": "withdraw"}));
    let reports = finished_reports(&mut fixture.manager).await;

    assert_eq!(
        control_applications(&reports),
        [applied(CONTROL_ID, "recorded")]
    );
    // `create` ended the run itself: nothing cancelled it or the run.
    assert!(!fixture.log.join("cancelled").exists());
    assert!(!fixture.log.join("cancel.args").exists());
    assert_eq!(order(&fixture.log), ["withdraw"]);
    assert_eq!(terminal_count(&reports), 1);
    assert_eq!(chosen_outcome(&reports).as_deref(), Some("withdrawn"));
}

// A withdrawal recorded beside a `resume` that only evaluated a held `external` wait is left
// pending by it; the runner runs the withdrawal once more on the waiting run, which ends it,
// reports nothing further and resumes nothing.
#[tokio::test]
async fn withdrawal_a_held_wait_evaluation_left_pending_is_finished_without_a_resume() {
    let mut fixture = fixture_with(
        TREE_DIGEST,
        "waiting",
        "null",
        &[
            ("TREE_TEST_WAIT_KIND", "external"),
            ("TREE_TEST_WAIT_SOURCE", "github"),
            ("TREE_TEST_RESUMES", "gated"),
            ("TREE_TEST_WITHDRAWS", "recorded withdrawn"),
        ],
    );
    fs::write(fixture.log.join("gate"), b"").unwrap();
    start(&mut fixture).await;
    wait_for_waiting(&mut fixture).await;
    // The run is reported waiting while `create` may still be running, so the withdrawal is
    // sent only once the gated evaluation of the held wait is in flight.
    crate::service::test_support::with_watchdog(poll_resumes_while(&fixture.log, |resumed| {
        resumed == 0
    }))
    .await
    .expect("the held wait was not evaluated");
    send_control(&mut fixture, CONTROL_ID, json!({"kind": "withdraw"}));
    wait_for_reports(&mut fixture.manager, |reports| {
        !control_applications(reports).is_empty()
    })
    .await;
    // The evaluation that held the run as the withdrawal arrived ends with the wait held.
    fs::remove_file(fixture.log.join("gate")).unwrap();
    let reports = finished_reports(&mut fixture.manager).await;

    assert_eq!(order(&fixture.log), ["resume", "withdraw", "withdraw"]);
    assert_eq!(
        control_applications(&reports),
        [applied(CONTROL_ID, "recorded")]
    );
    assert_eq!(terminal_count(&reports), 1);
    assert_eq!(chosen_outcome(&reports).as_deref(), Some("withdrawn"));
}

// A refused withdrawal reports the command's refusal code, and the run keeps waiting with no
// evaluation run.
#[tokio::test]
async fn refused_withdrawal_reports_its_code_and_the_run_keeps_waiting() {
    let mut fixture = control_wait_fixture("approval", &[("TREE_TEST_WITHDRAWS", "refuse")]);
    start(&mut fixture).await;
    wait_for_waiting(&mut fixture).await;
    send_control(&mut fixture, CONTROL_ID, json!({"kind": "withdraw"}));
    wait_for_reports(&mut fixture.manager, |reports| {
        !control_applications(reports).is_empty()
    })
    .await;
    crate::service::Sleeper::sleep(&crate::service::TokioSleeper, Duration::from_millis(100)).await;
    assert_eq!(resumes(&fixture.log), 0);
    assert_eq!(order(&fixture.log), ["withdraw"]);
    cancel_assignment(&mut fixture);
    let reports = finished_reports(&mut fixture.manager).await;

    assert_eq!(
        control_applications(&reports),
        [refused(CONTROL_ID, "mirror_credentials_unavailable")]
    );
    assert_eq!(chosen_outcome(&reports).as_deref(), Some("canceled"));
}

// A withdrawal whose command outlived its bound is read from the run's record, not its
// controls: `applied` `withdrawn` once the record reads `exited` `withdrawn`, and otherwise
// `refused` `control_command_failed`, the run's log naming the class `timeout`, and the run
// keeps waiting.
#[tokio::test]
async fn withdrawal_that_outlived_its_bound_is_read_from_the_run_record() {
    let mut ended = control_wait_fixture_bounded(
        "approval",
        &[("TREE_TEST_WITHDRAWS", "withdrawn_hang")],
        HANGING_CONTROL_BOUND,
    );
    start(&mut ended).await;
    wait_for_waiting(&mut ended).await;
    send_control(&mut ended, CONTROL_ID, json!({"kind": "withdraw"}));
    let reports = finished_reports(&mut ended.manager).await;

    assert_eq!(
        control_applications(&reports),
        [applied(CONTROL_ID, "withdrawn")]
    );
    assert_eq!(resumes(&ended.log), 0);
    assert_eq!(chosen_outcome(&reports).as_deref(), Some("withdrawn"));

    let mut unchanged = control_wait_fixture_bounded(
        "approval",
        &[("TREE_TEST_WITHDRAWS", "hang")],
        HANGING_CONTROL_BOUND,
    );
    start(&mut unchanged).await;
    wait_for_waiting(&mut unchanged).await;
    send_control(&mut unchanged, CONTROL_ID, json!({"kind": "withdraw"}));
    wait_for_reports(&mut unchanged.manager, |reports| {
        !control_applications(reports).is_empty()
    })
    .await;
    let failed = failure_lines(&run_log(&unchanged), "control_command_failed");
    assert_eq!(failed.len(), 1, "{failed:#?}");
    assert!(failed[0].contains("class=timeout"), "{}", failed[0]);
    assert_eq!(resumes(&unchanged.log), 0);
    cancel_assignment(&mut unchanged);
    let reports = finished_reports(&mut unchanged.manager).await;

    assert_eq!(
        control_applications(&reports),
        [refused(CONTROL_ID, "control_command_failed")]
    );
    assert_eq!(order(&unchanged.log), ["withdraw"]);
    assert_eq!(chosen_outcome(&reports).as_deref(), Some("canceled"));
}

#[tokio::test]
async fn record_left_running_without_its_process_is_resumed_once() {
    let mut fixture = fixture_with(
        TREE_DIGEST,
        "running",
        "null",
        &[("TREE_TEST_RESUMES", "continue")],
    );
    fs::write(fixture.log.join("proceed"), b"").unwrap();
    let reports = execute(&mut fixture).await;

    assert_eq!(resumes(&fixture.log), 1);
    assert_eq!(
        progress(&reports).first(),
        Some(&(1, 1, "running", json!(["build"])))
    );
    assert_eq!(terminal_count(&reports), 1);
    assert_eq!(chosen_outcome(&reports).as_deref(), Some("landed"));
}

#[tokio::test]
async fn unavailable_condition_leaves_the_wait_and_is_evaluated_again() {
    let mut fixture = fixture_with(
        TREE_DIGEST,
        "waiting",
        "null",
        &[
            ("TREE_TEST_WAIT_KIND", "external"),
            ("TREE_TEST_WAIT_SOURCE", "github"),
            ("TREE_TEST_RESUMES", "unavailable continue"),
        ],
    );
    fs::write(fixture.log.join("proceed"), b"").unwrap();
    let reports = execute(&mut fixture).await;

    assert_eq!(resumes(&fixture.log), 2);
    assert_eq!(
        progress(&reports).first(),
        Some(&(1, 1, "waiting", json!(["merge"])))
    );
    assert_eq!(terminal_count(&reports), 1);
    assert_eq!(chosen_outcome(&reports).as_deref(), Some("landed"));
}

#[tokio::test]
async fn cancellation_during_a_wait_cancels_the_run() {
    let mut fixture = fixture_with(
        TREE_DIGEST,
        "waiting",
        "null",
        &[
            ("TREE_TEST_WAIT_KIND", "external"),
            ("TREE_TEST_WAIT_SOURCE", "github"),
        ],
    );
    start(&mut fixture).await;
    wait_for_reports(&mut fixture.manager, |reports| {
        progress(reports)
            .iter()
            .any(|(_, _, state, _)| *state == "waiting")
    })
    .await;
    fixture
        .manager
        .handle_cancel(AssignmentCancel {
            effect_id: "eff_01k0z6r1w8f4jy2m7q9v3x5abm".to_owned(),
            assignment_id: fixture.offer.assignment_id.clone(),
            run_id: fixture.offer.run_id.clone(),
            attempt_id: fixture.offer.attempt_id.clone(),
            request_id: "cmd_01k0z6r1w8f4jy2m7q9v3x5abm".to_owned(),
            mode: CancellationMode::Graceful,
        })
        .unwrap();
    let reports = finished_reports(&mut fixture.manager).await;

    cancel_arguments(&fixture.log);
    assert_eq!(terminal_count(&reports), 1);
    let Some(ExecutionReport::TreeFinished { outcome, .. }) = reports.last() else {
        panic!("expected a tree finish: {reports:#?}");
    };
    assert_eq!(outcome["outcome"], "cancelled");
    assert_eq!(outcome["reason"], "user_request");
    assert_eq!(chosen_outcome(&reports).as_deref(), Some("canceled"));
}

fn stop_held_assignment(fixture: &mut Fixture) {
    let held = fixture.manager.held_assignments();
    fixture
        .manager
        .accept_welcome(
            &held,
            &[AssignmentAnswer {
                assignment_id: fixture.offer.assignment_id.clone(),
                answer: AssignmentAnswerAnswer::Stop,
            }],
        )
        .unwrap();
}

#[tokio::test]
async fn a_cloud_stop_ends_the_running_tree_without_reporting_an_outcome() {
    let mut fixture = fixture(TREE_DIGEST, "cancellable", "null");
    start(&mut fixture).await;
    wait_for_reports(&mut fixture.manager, |reports| {
        reported_state(reports, "running")
    })
    .await;
    stop_held_assignment(&mut fixture);
    wait_for_assignment_settled(&mut fixture.manager, &fixture.offer.assignment_id).await;

    assert!(!fixture.log.join("cancel.args").exists());
    assert_eq!(local_record(&fixture.log)["state"], "running");
    let reports = queued_assignment_reports(&mut fixture.manager, &fixture.offer.assignment_id);
    assert_eq!(terminal_count(&reports), 0);
}

/// An event's kind, its count, and the run and assignment it names.
type LoggedRun = (
    OpenWord<RunnerEventKind>,
    u64,
    Option<String>,
    Option<String>,
);

/// The kinds, counts and run and assignment IDs of the events `manager` logged, the newest
/// first.
fn logged_runs(manager: &AssignmentManager) -> Vec<LoggedRun> {
    manager
        .runner_events
        .newest_first()
        .into_iter()
        .map(|event| (event.kind, event.count, event.run_id, event.assignment_id))
        .collect()
}

/// The `run.json` of the run `create` made in the run-scoped home.
fn local_record(log: &Path) -> Value {
    let home = logged_lines(log, "create.env")
        .into_iter()
        .find_map(|line| line.strip_prefix("USEFUL_HOME=").map(PathBuf::from))
        .unwrap();
    serde_json::from_slice(
        &fs::read(home.join(
            "workflows/def_01k0z6r1w8f4jy2m7q9v3x5loc/runs/run_01k0z6r1w8f4jy2m7q9v3x5loc/run.json",
        ))
        .unwrap(),
    )
    .unwrap()
}

/// Shuts the runner down once the run reads `state`, then asserts the shutdown ran no
/// `useful workflow run cancel`, left the record reading `state` with no outcome, and reported
/// the attempt interrupted with no exit, so a continuation can adopt the run.
async fn shut_down_at(mut fixture: Fixture, state: &str) {
    start(&mut fixture).await;
    wait_for_reports(&mut fixture.manager, |reports| {
        progress(reports)
            .iter()
            .any(|(_, _, reported, _)| *reported == state)
    })
    .await;
    fixture.manager.begin_shutdown().unwrap();
    let reports = finished_reports(&mut fixture.manager).await;

    // No `cancel`, so no `canceled` outcome and no `onOutcome.canceled` mirror write.
    assert!(!fixture.log.join("cancel.args").exists());
    let record = local_record(&fixture.log);
    assert_eq!(record["state"], state);
    assert_eq!(record["outcome"], Value::Null);
    assert_eq!(terminal_count(&reports), 1);
    assert!(
        matches!(
            reports.last(),
            Some(ExecutionReport::Interrupted { reason, terminal_outcome, .. })
                if reason == "graceful_shutdown"
                    && terminal_outcome["reason"] == "runner_shutdown"
        ),
        "{reports:#?}"
    );
}

#[tokio::test]
async fn runner_shutdown_kills_the_running_stage_and_leaves_the_run_unexited() {
    // The `cancellable` process runs until `cancel` would end it, so a record still
    // `running` once the attempt finishes shows its group was killed.
    shut_down_at(fixture(TREE_DIGEST, "cancellable", "null"), "running").await;
}

#[tokio::test]
async fn runner_shutdown_during_a_wait_leaves_the_run_waiting() {
    shut_down_at(
        fixture_with(
            TREE_DIGEST,
            "waiting",
            "null",
            &[
                ("TREE_TEST_WAIT_KIND", "external"),
                ("TREE_TEST_WAIT_SOURCE", "github"),
            ],
        ),
        "waiting",
    )
    .await;
}

/// Whether `reports` end in the attempt's interruption by the runner's shutdown.
fn interrupted_by_shutdown(reports: &[ExecutionReport]) -> bool {
    terminal_count(reports) == 1
        && matches!(
            reports.last(),
            Some(ExecutionReport::Interrupted { reason, terminal_outcome, .. })
                if reason == "graceful_shutdown"
                    && terminal_outcome["reason"] == "runner_shutdown"
        )
}

/// Whether the manager's stop is complete once every observation queued so far but a
/// terminal report, which the test acknowledges itself, has been sent, as the connection
/// sends them.
fn dispatched_shutdown_complete(manager: &mut AssignmentManager) -> bool {
    for pending in manager.pending_observations(&std::collections::BTreeSet::new(), 100) {
        if !matches!(
            &pending.observation,
            AssignmentObservation::Execution { report, .. } if report.is_terminal()
        ) {
            manager.mark_observation_encoded(pending.id);
        }
    }
    manager.shutdown_complete()
}

#[tokio::test]
async fn idle_stop_leaves_a_waiting_run_to_continue() {
    let mut fixture = fixture_with(
        TREE_DIGEST,
        "waiting",
        "null",
        &[
            ("TREE_TEST_WAIT_KIND", "external"),
            ("TREE_TEST_WAIT_SOURCE", "github"),
        ],
    );
    let before = fixture.manager.idle_holds().unwrap();
    let log = per_run_log(&fixture, &fixture.offer);
    fs::write(log.join("proceed"), b"").unwrap();
    start(&mut fixture).await;
    wait_for_reports(&mut fixture.manager, |reports| {
        reported_state(reports, "waiting")
    })
    .await;
    assert_eq!(fixture.manager.idle_holds(), None);
    assert!(!fixture.manager.begin_idle_shutdown(before).unwrap());
    fs::write(log.join("answer"), "continue").unwrap();
    let reports = finished_reports(&mut fixture.manager).await;
    assert_eq!(chosen_outcome(&reports).as_deref(), Some("landed"));
}

#[tokio::test]
async fn idle_stop_after_a_finished_run_requires_a_fresh_interval_and_declines_new_work() {
    let mut fixture = fixture(TREE_DIGEST, "exited", r#""landed""#);
    let before = fixture.manager.idle_holds().unwrap();
    start(&mut fixture).await;
    finished_reports(&mut fixture.manager).await;
    settled_observations(&mut fixture.manager).await;
    let after = fixture.manager.idle_holds().unwrap();
    assert!(!fixture.manager.begin_idle_shutdown(after).unwrap());
    dispatched_shutdown_complete(&mut fixture.manager);
    assert!(!fixture.manager.begin_idle_shutdown(before).unwrap());
    assert!(fixture.manager.begin_idle_shutdown(after).unwrap());
    let offer = other_offer(&fixture.offer, '6');
    assert_eq!(
        start_other(&mut fixture, &offer, '6').await,
        Some(AssignmentDecline::CapacityUnavailable)
    );
    assert!(dispatched_shutdown_complete(&mut fixture.manager));
}

#[tokio::test]
async fn idle_stop_loses_to_an_admitted_offer_which_then_lands() {
    let mut fixture = fixture(TREE_DIGEST, "exited", r#""landed""#);
    let before = fixture.manager.idle_holds().unwrap();
    assert_eq!(
        prepare_offered(&mut fixture.manager, &fixture.offer).await,
        None
    );
    assert!(!fixture.manager.begin_idle_shutdown(before).unwrap());
    start_offered(&mut fixture.manager, &fixture.offer).spawn();
    let reports = finished_reports(&mut fixture.manager).await;
    assert_eq!(chosen_outcome(&reports).as_deref(), Some("landed"));
}

// A graceful stop interrupts every run the runner holds, a waiting one left waiting for a
// continuation, and completes once each has reported and released its root.
#[tokio::test]
async fn runner_shutdown_interrupts_every_held_run() {
    let mut fixture = fixture_with(
        TREE_DIGEST,
        "waiting",
        "null",
        &[
            ("TREE_TEST_WAIT_KIND", "external"),
            ("TREE_TEST_WAIT_SOURCE", "github"),
        ],
    );
    let first = fixture.offer.clone();
    let second = other_offer(&first, '6');
    let first_log = per_run_log(&fixture, &first);
    let second_log = per_run_log(&fixture, &second);
    // The second run's `create` holds a running record while `running` exists.
    fs::write(second_log.join("running"), b"").unwrap();
    start(&mut fixture).await;
    wait_for_assignment_reports(&mut fixture.manager, &first.assignment_id, |reports| {
        reported_state(reports, "waiting")
    })
    .await;
    assert_eq!(start_other(&mut fixture, &second, '6').await, None);
    wait_for_assignment_reports(&mut fixture.manager, &second.assignment_id, |reports| {
        reported_state(reports, "running")
    })
    .await;

    fixture.manager.begin_shutdown().unwrap();
    assert!(!dispatched_shutdown_complete(&mut fixture.manager));
    let first_reports =
        finished_assignment_reports(&mut fixture.manager, &first.assignment_id).await;
    assert!(
        interrupted_by_shutdown(&first_reports),
        "{first_reports:#?}"
    );
    assert!(!dispatched_shutdown_complete(&mut fixture.manager));
    let second_reports =
        finished_assignment_reports(&mut fixture.manager, &second.assignment_id).await;
    assert!(
        interrupted_by_shutdown(&second_reports),
        "{second_reports:#?}"
    );
    settled_observations(&mut fixture.manager).await;
    assert!(dispatched_shutdown_complete(&mut fixture.manager));

    // The waiting run was neither cancelled nor ended: its record waits for a continuation.
    assert!(!first_log.join("cancel.args").exists());
    let record = local_record(&first_log);
    assert_eq!(record["state"], "waiting");
    assert_eq!(record["outcome"], Value::Null);
    // The second run's `create` would have gone on to write its wait; a record still
    // `running` once the attempt finished shows its process group was killed.
    assert!(!second_log.join("cancel.args").exists());
    assert_eq!(local_record(&second_log)["state"], "running");
}

#[tokio::test]
async fn assignment_cancellation_cancels_the_local_run() {
    let mut fixture = fixture(TREE_DIGEST, "cancellable", "null");
    assert_eq!(
        prepare_offered(&mut fixture.manager, &fixture.offer).await,
        None
    );
    start_offered(&mut fixture.manager, &fixture.offer).spawn();
    fixture
        .manager
        .handle_cancel(AssignmentCancel {
            effect_id: "eff_01k0z6r1w8f4jy2m7q9v3x5abm".to_owned(),
            assignment_id: fixture.offer.assignment_id.clone(),
            run_id: fixture.offer.run_id.clone(),
            attempt_id: fixture.offer.attempt_id.clone(),
            request_id: "cmd_01k0z6r1w8f4jy2m7q9v3x5abm".to_owned(),
            mode: CancellationMode::Graceful,
        })
        .unwrap();
    let reports = finished_reports(&mut fixture.manager).await;

    let cancel = cancel_arguments(&fixture.log);
    assert!(cancel[3].ends_with("/runs/run_01k0z6r1w8f4jy2m7q9v3x5loc"));
    let Some(ExecutionReport::TreeFinished { outcome, exit, .. }) = reports.last() else {
        panic!("expected a tree finish: {reports:#?}");
    };
    assert_eq!(outcome["outcome"], "cancelled");
    assert_eq!(outcome["reason"], "user_request");
    assert_eq!(exit.chosen_outcome.as_deref(), Some("canceled"));
}

const CANCELLATION_FINALIZER_TREE: &[TreeFile] = &[
    TreeFile {
        path: "workflow.yaml",
        bytes: br#"schemaVersion: 1
name: cancellationFinalizer
environmentPassthrough: [RECORD]
outcomes: [succeeded, failed]
steps:
  work: {kind: workflow, workflow: child.yaml, on: {succeeded: exit.succeeded, failed: exit.failed}}
"#,
        executable: false,
    },
    TreeFile {
        path: "child.yaml",
        bytes: br#"schemaVersion: 1
environmentPassthrough: [RECORD]
steps:
  hold:
    kind: cmd
    command: {argv: [sh, -ec, 'touch "$RECORD/running"; exec sleep 300']}
finalizers:
  release:
    kind: cmd
    when: [cancelled]
    command:
      argv:
        - sh
        - -ec
        - |
          touch "$RECORD/finalizing"
          while test ! -e "$RECORD/proceed"; do sleep 0.05; done
          sleep 3
          touch "$RECORD/released"
"#,
        executable: false,
    },
];

// SC-WFFINALIZE-3
#[tokio::test]
async fn a_graceful_cancellation_lets_a_finalizer_outlive_the_grace() {
    let record = tempfile::tempdir().unwrap();
    let mut fixture = fixture_sourced(
        TREE_DIGEST,
        "exited",
        "null",
        &[("RECORD", record.path().to_str().unwrap())],
        None,
        tuned(super::command::SHORT_COMMAND_BOUND),
        fixture_source_broker,
        OfferedTree {
            files: CANCELLATION_FINALIZER_TREE,
            useful: |_| built_useful(),
        },
    );
    let tree = fixture.offer.execution_spec.workflow_tree.as_mut().unwrap();
    tree.digest = validated_digest(&built_useful(), CANCELLATION_FINALIZER_TREE);
    tree.bindings = json!({});
    tree.resolution = json!({});
    tree.stop_before = None;

    start(&mut fixture).await;
    wait_for_record_condition(|| record.path().join("running").exists()).await;
    cancel_assignment(&mut fixture);

    wait_for_record_condition(|| record.path().join("finalizing").exists()).await;
    fixture
        .manager
        .handle_cancel(AssignmentCancel {
            effect_id: "eff_01k0z6r1w8f4jy2m7q9v3x5abn".to_owned(),
            assignment_id: fixture.offer.assignment_id.clone(),
            run_id: fixture.offer.run_id.clone(),
            attempt_id: fixture.offer.attempt_id.clone(),
            request_id: "cmd_01k0z6r1w8f4jy2m7q9v3x5abn".to_owned(),
            mode: CancellationMode::Graceful,
        })
        .unwrap();
    fs::write(record.path().join("proceed"), b"").unwrap();
    let reports = finished_reports(&mut fixture.manager).await;

    assert!(
        record.path().join("released").exists(),
        "the finalizer did not finish: {reports:#?}"
    );
    let Some(ExecutionReport::TreeFinished { outcome, .. }) = reports.last() else {
        panic!("expected a tree finish: {reports:#?}");
    };
    assert_eq!(outcome["outcome"], "cancelled");
    assert_eq!(outcome["reason"], "user_request");
}

#[tokio::test]
async fn runner_shutdown_stops_a_gracefully_cancelled_tree_after_the_grace() {
    use crate::service::test_support::with_bound;

    const ROOT_FINALIZER_TREE: &[TreeFile] = &[TreeFile {
        path: "workflow.yaml",
        bytes: br#"schemaVersion: 1
name: shutdownDuringFinalization
environmentPassthrough: [RECORD]
steps:
  hold:
    kind: cmd
    command: {argv: [sh, -ec, 'touch "$RECORD/running"; exec sleep 300']}
finalizers:
  release:
    kind: cmd
    when: [cancelled]
    command:
      argv:
        - sh
        - -ec
        - |
          touch "$RECORD/finalizing"
          while test ! -e "$RECORD/proceed"; do sleep 0.05; done
          touch "$RECORD/released"
"#,
        executable: false,
    }];

    let record = tempfile::tempdir().unwrap();
    let mut fixture = fixture_sourced(
        TREE_DIGEST,
        "exited",
        "null",
        &[("RECORD", record.path().to_str().unwrap())],
        None,
        tuned(super::command::SHORT_COMMAND_BOUND),
        fixture_source_broker,
        OfferedTree {
            files: ROOT_FINALIZER_TREE,
            useful: |_| built_useful(),
        },
    );
    let tree = fixture.offer.execution_spec.workflow_tree.as_mut().unwrap();
    tree.digest = validated_digest(&built_useful(), ROOT_FINALIZER_TREE);
    tree.bindings = json!({});
    tree.resolution = json!({});
    tree.stop_before = None;

    start(&mut fixture).await;
    wait_for_record_condition(|| record.path().join("running").exists()).await;
    cancel_assignment(&mut fixture);
    wait_for_record_condition(|| record.path().join("finalizing").exists()).await;
    fixture_sleeper().sleep(Duration::from_secs(3)).await;

    fixture.manager.begin_shutdown().unwrap();
    let reports = with_bound(
        Duration::from_secs(5),
        finished_reports(&mut fixture.manager),
    )
    .await;
    if reports.is_err() {
        fs::write(record.path().join("proceed"), b"").unwrap();
        let _ = with_bound(
            Duration::from_secs(5),
            finished_reports(&mut fixture.manager),
        )
        .await;
    }
    let reports = reports.expect("runner shutdown did not stop a running finalizer");
    assert!(interrupted_by_shutdown(&reports), "{reports:#?}");
    // Let the finalizer through: one the shutdown stopped is no longer there to finish.
    fs::write(record.path().join("proceed"), b"").unwrap();
    fixture_sleeper().sleep(Duration::from_secs(1)).await;
    assert!(!record.path().join("released").exists());
}

#[tokio::test]
async fn a_cancellation_the_process_never_accepts_kills_its_group_at_the_grace() {
    let mut fixture = fixture(TREE_DIGEST, "waiting", "null");
    let hold = fixture.log.join("running");
    fs::write(&hold, b"").unwrap();
    start(&mut fixture).await;
    wait_for_reports(&mut fixture.manager, |reports| {
        reported_state(reports, "running")
    })
    .await;
    cancel_assignment(&mut fixture);
    let reports = finished_reports(&mut fixture.manager).await;

    assert_eq!(terminal_count(&reports), 1);
    assert!(hold.exists());
    assert_eq!(local_record(&fixture.log)["state"], "running");
}

/// The contract fixture's delivery, as delivery `id`.
fn delivery(id: &str) -> TriggerDelivery {
    let CloudFrame::TriggerDelivery { delivery, .. } = decode_cloud_frame(include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../tests/fixtures/runner-protocol/v1/valid/cloud-trigger-delivery.json"
    )))
    .unwrap() else {
        panic!("expected a trigger delivery");
    };
    TriggerDelivery {
        delivery_id: id.to_owned(),
        ..delivery
    }
}

/// Hands `delivery` to the fixture's manager as the connection does a `trigger_delivery`.
fn deliver(fixture: &mut Fixture, delivery: TriggerDelivery) {
    let offer = fixture.offer.clone();
    deliver_to(fixture, &offer, delivery);
}

/// `deliver` for the assignment of `offer`.
fn deliver_to(fixture: &mut Fixture, offer: &AssignmentOffer, delivery: TriggerDelivery) {
    fixture
        .manager
        .handle_trigger_delivery(AssignmentTriggerDelivery {
            effect_id: "eff_01k0z6r1w8f4jy2m7q9v3x5atd".to_owned(),
            assignment_id: offer.assignment_id.clone(),
            run_id: offer.run_id.clone(),
            attempt_id: offer.attempt_id.clone(),
            delivery,
        })
        .unwrap();
}

/// The applications among `reports`, in order.
fn applications(reports: &[ExecutionReport]) -> Vec<TriggerDeliveryApplication> {
    reports
        .iter()
        .filter_map(|report| match report {
            ExecutionReport::TriggerDeliveryApplied { application } => Some(application.clone()),
            _ => None,
        })
        .collect()
}

fn logged_json(log: &Path, name: &str) -> Value {
    serde_json::from_slice(&fs::read(log.join(name)).unwrap()).unwrap()
}

/// The one `approve` the runner ran records the control alone, leaving the resume to the
/// runner.
fn assert_recorded_only_approval(log: &Path) {
    let commands = logged_lines(log, "control.args");
    assert_eq!(commands.len(), 1, "{commands:#?}");
    assert!(
        commands[0].starts_with("workflow run approve "),
        "{}",
        commands[0]
    );
    assert!(
        commands[0].ends_with(" --record-only --json"),
        "{}",
        commands[0]
    );
}

fn order(log: &Path) -> Vec<String> {
    fs::read_to_string(log.join("order"))
        .unwrap_or_default()
        .lines()
        .map(str::to_owned)
        .collect()
}

fn canceled_observation() -> Option<TriggerIssueObservation> {
    Some(TriggerIssueObservation {
        team: Some("team_8c1b".to_owned()),
        state: "state_canceled".to_owned(),
        updated_at: Some("2026-07-23T00:00:07.512Z".to_owned()),
    })
}

#[tokio::test]
async fn delivery_during_an_external_wait_is_applied_once_and_its_action_reported() {
    let mut fixture = fixture_with(
        TREE_DIGEST,
        "waiting",
        "null",
        &[
            ("TREE_TEST_WAIT_KIND", "external"),
            ("TREE_TEST_WAIT_SOURCE", "github"),
            ("TREE_TEST_EVENT", "cancel"),
        ],
    );
    start(&mut fixture).await;
    wait_for_reports(&mut fixture.manager, |reports| {
        progress(reports)
            .iter()
            .any(|(_, _, state, _)| *state == "waiting")
    })
    .await;
    let delivered = delivery("wtd_01k0z6r1w8f4jy2m7q9v3x5abt");
    // A redelivered effect carries the same delivery, which is applied once.
    deliver(&mut fixture, delivered.clone());
    deliver(&mut fixture, delivered.clone());
    let reports = finished_reports(&mut fixture.manager).await;

    let event = logged_lines(&fixture.log, "event.args");
    assert_eq!(event[..3], ["workflow", "run", "event"]);
    assert!(event[3].ends_with("/runs/run_01k0z6r1w8f4jy2m7q9v3x5loc"));
    assert_eq!(
        [&event[4], &event[6], &event[8]],
        ["--event", "--claim", "--json"]
    );
    assert_eq!(logged_json(&fixture.log, "event.json"), delivered.event);
    assert_eq!(logged_json(&fixture.log, "claim.json"), delivered.claim);
    assert_eq!(
        order(&fixture.log)
            .iter()
            .filter(|command| *command == "event")
            .count(),
        1
    );
    assert_eq!(
        applications(&reports),
        [TriggerDeliveryApplication {
            delivery_id: "wtd_01k0z6r1w8f4jy2m7q9v3x5abt".to_owned(),
            outcome: TriggerDeliveryOutcome::Applied(TriggerDeliveryAction::Cancel),
            observation: canceled_observation(),
        }]
    );
    assert!(!fixture.log.join("cancel.args").exists());
    assert_eq!(terminal_count(&reports), 1);
    let Some(ExecutionReport::TreeFinished { outcome, .. }) = reports.last() else {
        panic!("expected a tree finish: {reports:#?}");
    };
    assert_eq!(outcome["outcome"], "cancelled");
    assert_eq!(chosen_outcome(&reports).as_deref(), Some("canceled"));
}

#[tokio::test]
async fn delivery_while_a_process_runs_is_applied_beside_it() {
    let mut fixture = fixture_with(
        TREE_DIGEST,
        "cancellable",
        "null",
        &[("TREE_TEST_EVENT", "cancel")],
    );
    start(&mut fixture).await;
    wait_for_reports(&mut fixture.manager, |reports| {
        progress(reports)
            .iter()
            .any(|(_, _, state, _)| *state == "running")
    })
    .await;
    deliver(&mut fixture, delivery("wtd_01k0z6r1w8f4jy2m7q9v3x5abt"));
    let reports = finished_reports(&mut fixture.manager).await;

    assert_eq!(order(&fixture.log), ["event"]);
    assert!(!fixture.log.join("cancel.args").exists());
    assert_eq!(
        applications(&reports),
        [TriggerDeliveryApplication {
            delivery_id: "wtd_01k0z6r1w8f4jy2m7q9v3x5abt".to_owned(),
            outcome: TriggerDeliveryOutcome::Applied(TriggerDeliveryAction::Cancel),
            observation: canceled_observation(),
        }]
    );
    assert_eq!(terminal_count(&reports), 1);
    assert_eq!(chosen_outcome(&reports).as_deref(), Some("canceled"));
}

#[tokio::test]
async fn refused_application_reports_its_code_and_the_run_keeps_waiting() {
    let mut fixture = fixture_with(
        TREE_DIGEST,
        "waiting",
        "null",
        &[
            ("TREE_TEST_WAIT_KIND", "external"),
            ("TREE_TEST_WAIT_SOURCE", "github"),
            ("TREE_TEST_EVENT", "not_later"),
        ],
    );
    start(&mut fixture).await;
    wait_for_reports(&mut fixture.manager, |reports| {
        progress(reports)
            .iter()
            .any(|(_, _, state, _)| *state == "waiting")
    })
    .await;
    deliver(&mut fixture, delivery("wtd_01k0z6r1w8f4jy2m7q9v3x5abt"));
    wait_for_reports(&mut fixture.manager, |reports| {
        !applications(reports).is_empty()
    })
    .await;
    // The wait is still held and evaluated at its interval.
    let resumed = resumes(&fixture.log);
    crate::service::test_support::with_watchdog(poll_resumes_while(&fixture.log, |now| {
        now <= resumed
    }))
    .await
    .expect("the held wait was not evaluated again");

    fixture
        .manager
        .handle_cancel(AssignmentCancel {
            effect_id: "eff_01k0z6r1w8f4jy2m7q9v3x5abm".to_owned(),
            assignment_id: fixture.offer.assignment_id.clone(),
            run_id: fixture.offer.run_id.clone(),
            attempt_id: fixture.offer.attempt_id.clone(),
            request_id: "cmd_01k0z6r1w8f4jy2m7q9v3x5abm".to_owned(),
            mode: CancellationMode::Graceful,
        })
        .unwrap();
    let reports = finished_reports(&mut fixture.manager).await;
    assert_eq!(
        applications(&reports),
        [TriggerDeliveryApplication {
            delivery_id: "wtd_01k0z6r1w8f4jy2m7q9v3x5abt".to_owned(),
            outcome: TriggerDeliveryOutcome::Refused {
                code: "event_not_later".to_owned(),
            },
            observation: None,
        }]
    );
    cancel_arguments(&fixture.log);
    assert_eq!(terminal_count(&reports), 1);
    assert_eq!(chosen_outcome(&reports).as_deref(), Some("canceled"));
}

// An applied `withdraw` is reported from the event command's `actionOutcome`, `recorded` for a
// live run's withdrawal its process ends `withdrawn`; one whose `actionOutcome` names no
// withdrawal is `event_command_failed`.
#[tokio::test]
async fn applied_withdrawal_is_reported_from_its_action_outcome() {
    for (action_outcome, expected, observation) in [
        (
            r#""recorded""#,
            TriggerDeliveryOutcome::Applied(TriggerDeliveryAction::Withdraw),
            canceled_observation(),
        ),
        (
            r#""withdrawn""#,
            TriggerDeliveryOutcome::Applied(TriggerDeliveryAction::Withdraw),
            canceled_observation(),
        ),
        (
            "null",
            TriggerDeliveryOutcome::Refused {
                code: "event_command_failed".to_owned(),
            },
            None,
        ),
    ] {
        let mut fixture = fixture_with(
            TREE_DIGEST,
            "waiting",
            "null",
            &[
                ("TREE_TEST_WAIT_KIND", "external"),
                ("TREE_TEST_WAIT_SOURCE", "github"),
                ("TREE_TEST_EVENT", "withdraw"),
                ("TREE_TEST_ACTION_OUTCOME", action_outcome),
            ],
        );
        start(&mut fixture).await;
        wait_for_reports(&mut fixture.manager, |reports| {
            progress(reports)
                .iter()
                .any(|(_, _, state, _)| *state == "waiting")
        })
        .await;
        deliver(&mut fixture, delivery("wtd_01k0z6r1w8f4jy2m7q9v3x5abt"));
        wait_for_reports(&mut fixture.manager, |reports| {
            !applications(reports).is_empty()
        })
        .await;
        fixture
            .manager
            .handle_cancel(AssignmentCancel {
                effect_id: "eff_01k0z6r1w8f4jy2m7q9v3x5abm".to_owned(),
                assignment_id: fixture.offer.assignment_id.clone(),
                run_id: fixture.offer.run_id.clone(),
                attempt_id: fixture.offer.attempt_id.clone(),
                request_id: "cmd_01k0z6r1w8f4jy2m7q9v3x5abm".to_owned(),
                mode: CancellationMode::Graceful,
            })
            .unwrap();
        let reports = finished_reports(&mut fixture.manager).await;
        assert_eq!(
            applications(&reports),
            [TriggerDeliveryApplication {
                delivery_id: "wtd_01k0z6r1w8f4jy2m7q9v3x5abt".to_owned(),
                outcome: expected,
                observation,
            }],
            "{action_outcome}"
        );
    }
}

/// Sets the deliveries `fixture`'s offer carries as pending.
fn with_pending(mut fixture: Fixture, pending: Vec<TriggerDelivery>) -> Fixture {
    fixture
        .offer
        .execution_spec
        .workflow_tree
        .as_mut()
        .unwrap()
        .pending_deliveries = pending;
    fixture
}

/// A fixture of the edge-scheduled `EDGE_TREE_FILES` whose offer carries `pending`
/// deliveries, `create` leaving the run at the stop before its first step and each
/// delivery answered by `event`.
fn pending_fixture(event: &str, pending: Vec<TriggerDelivery>) -> Fixture {
    let fixture = fixture_sourced(
        TREE_DIGEST,
        "waiting",
        "null",
        &[
            ("TREE_TEST_WAIT_KIND", "stop"),
            ("TREE_TEST_WAIT_SOURCE", "um"),
            ("TREE_TEST_EVENT", event),
            ("TREE_TEST_RESUMES", "continue"),
        ],
        None,
        tuned(super::command::SHORT_COMMAND_BOUND),
        fixture_source_broker,
        EDGE_TREE_FILES,
    );
    fs::write(fixture.log.join("proceed"), b"").unwrap();
    with_pending(fixture, pending)
}

/// The values `--pause-before` takes in the logged `create` arguments, in order.
fn create_stops(log: &Path) -> Vec<String> {
    logged_lines(log, "create.args")
        .windows(2)
        .filter(|pair| pair[0] == "--pause-before")
        .map(|pair| pair[1].clone())
        .collect()
}

/// The application of a delivery `event` refused `issue_in_owned_state`.
fn refused_owned(id: &str) -> TriggerDeliveryApplication {
    TriggerDeliveryApplication {
        delivery_id: id.to_owned(),
        outcome: TriggerDeliveryOutcome::Refused {
            code: "issue_in_owned_state".to_owned(),
        },
        observation: Some(TriggerIssueObservation {
            team: Some("team_8c1b".to_owned()),
            state: "state_build".to_owned(),
            updated_at: None,
        }),
    }
}

#[tokio::test]
async fn pending_deliveries_apply_before_the_first_step_and_a_surviving_run_is_lifted() {
    let mut fixture = pending_fixture(
        "owned",
        vec![
            delivery("wtd_01k0z6r1w8f4jy2m7q9v3x5abt"),
            delivery("wtd_01k0z6r1w8f4jy2m7q9v3x5abx"),
        ],
    );
    let reports = execute(&mut fixture).await;

    // The stop before the first step, a `workflow` step, is earlier than the start's
    // `review`.
    assert_eq!(create_stops(&fixture.log), ["build"]);
    assert_eq!(
        order(&fixture.log),
        ["event", "event", "stop", "lift", "resume"]
    );
    // The start's own stop is placed before the runner's is lifted.
    let stop = logged_lines(&fixture.log, "stop.args");
    assert_eq!(stop[..3], ["workflow", "run", "pause"]);
    assert!(stop[3].ends_with("/runs/run_01k0z6r1w8f4jy2m7q9v3x5loc"));
    assert_eq!(stop[4], "--before=review");
    let lift = logged_lines(&fixture.log, "lift.args");
    assert_eq!(lift[..3], ["workflow", "run", "unpause"]);
    assert_eq!(lift[4..], ["--before=build", "--json"]);
    assert_eq!(
        applications(&reports),
        [
            refused_owned("wtd_01k0z6r1w8f4jy2m7q9v3x5abt"),
            refused_owned("wtd_01k0z6r1w8f4jy2m7q9v3x5abx"),
        ]
    );
    assert_eq!(terminal_count(&reports), 1);
    assert_eq!(chosen_outcome(&reports).as_deref(), Some("landed"));
}

// On a root the runtime holds before nowhere, the runner adds no stop of its own; the
// offer's pending deliveries are applied and reported once `create` returns, with no `stop`,
// `lift` or `resume` for them.
#[tokio::test]
async fn pending_deliveries_on_a_root_the_runtime_cannot_hold_apply_without_a_stop_of_the_runners()
{
    let mut fixture = with_pending(
        fixture_with(
            TREE_DIGEST,
            "exited",
            "\"planned\"",
            &[("TREE_TEST_EVENT", "owned")],
        ),
        vec![
            delivery("wtd_01k0z6r1w8f4jy2m7q9v3x5abt"),
            delivery("wtd_01k0z6r1w8f4jy2m7q9v3x5abx"),
        ],
    );
    let tree = fixture.offer.execution_spec.workflow_tree.as_mut().unwrap();
    tree.stop_before = None;
    let reports = execute(&mut fixture).await;

    assert_eq!(create_stops(&fixture.log), Vec::<String>::new());
    assert_eq!(order(&fixture.log), ["event", "event"]);
    assert_eq!(
        applications(&reports),
        [
            refused_owned("wtd_01k0z6r1w8f4jy2m7q9v3x5abt"),
            refused_owned("wtd_01k0z6r1w8f4jy2m7q9v3x5abx"),
        ]
    );
    assert_eq!(terminal_count(&reports), 1);
    assert_eq!(chosen_outcome(&reports).as_deref(), Some("planned"));
}

// The start's stop reaches `create` as named on a root the runtime holds before nowhere,
// pending deliveries or not, and the runtime's refusal of it ends the attempt before
// anything of the runner's runs.
#[tokio::test]
async fn a_start_stop_the_runtime_cannot_hold_reaches_create_and_its_refusal_ends_the_run() {
    let mut fixture = with_pending(
        fixture_with(
            TREE_DIGEST,
            "refused",
            "null",
            &[("TREE_TEST_REFUSAL", "step_not_holdable")],
        ),
        vec![delivery("wtd_01k0z6r1w8f4jy2m7q9v3x5abt")],
    );
    let reports = execute(&mut fixture).await;

    assert_eq!(create_stops(&fixture.log), ["review"]);
    assert_eq!(order(&fixture.log), Vec::<String>::new());
    assert_eq!(applications(&reports), []);
    let payload = &finished_payload(&reports, &fixture.offer);
    assert_eq!(payload["outcome"]["outcome"], "failed");
    assert_eq!(
        payload["diagnostic"],
        json!({
            "stage": "tree_run_create_refused",
            "declineCause": "step_not_holdable",
        })
    );
    assert!(payload.get("chosenOutcome").is_none());
}

#[tokio::test]
async fn pending_delivery_that_cancels_the_run_leaves_its_stop_in_place() {
    let mut fixture = pending_fixture("cancel", vec![delivery("wtd_01k0z6r1w8f4jy2m7q9v3x5abt")]);
    let reports = execute(&mut fixture).await;

    assert_eq!(order(&fixture.log), ["event"]);
    assert_eq!(
        applications(&reports),
        [TriggerDeliveryApplication {
            delivery_id: "wtd_01k0z6r1w8f4jy2m7q9v3x5abt".to_owned(),
            outcome: TriggerDeliveryOutcome::Applied(TriggerDeliveryAction::Cancel),
            observation: canceled_observation(),
        }]
    );
    let Some(ExecutionReport::TreeFinished { outcome, .. }) = reports.last() else {
        panic!("expected a tree finish: {reports:#?}");
    };
    assert_eq!(outcome["outcome"], "cancelled");
    assert_eq!(chosen_outcome(&reports).as_deref(), Some("canceled"));
}

fn exited(outcome: &str) -> super::records::TreeRecord {
    super::records::TreeRecord {
        state: super::records::RecordState::Exited,
        outcome: Some(outcome.to_owned()),
        attempts: 1,
        position: Vec::new(),
        subject: None,
        mirror: Vec::new(),
        earlier_writes: 0,
        exports: Vec::new(),
    }
}

/// `conclude` over the engine's result the last command's `document` carries.
fn conclude_documented(
    record: Option<&super::records::TreeRecord>,
    document: Option<&Value>,
    cancellation: Option<CancellationReason>,
) -> TreeConclusion {
    conclude(
        record,
        document
            .and_then(super::records::EngineResult::from_document)
            .as_ref(),
        cancellation,
    )
}

/// The last document of a run whose engine result reads `outcome`.
fn result_document(outcome: &str) -> Value {
    json!({ "outcome": outcome, "result": { "outcome": outcome } })
}

/// Each transition's gate it leaves and state it enters.
fn gates(transitions: &[Value]) -> Vec<(Value, Value)> {
    transitions
        .iter()
        .map(|event| (event["from"]["gate"].clone(), event["to"]["state"].clone()))
        .collect()
}

// An exited run is reported by the engine's result, never by the name of the outcome its
// workflow chose, which travels as the chosen outcome; the engine's own `canceled` and
// `withdrawn` are a cancellation whatever the result reads.
#[test]
fn exited_records_conclude_from_the_engine_result_not_the_chosen_outcome() {
    let issue = json!({
        "node": {"id": "build", "role": "step"},
        "state": "failed",
        "detail": {"phase": "execution", "code": "command_exit", "exitCode": 2},
    });
    // A run that succeeded and chose an outcome its workflow names `failed`.
    let TreeConclusion::Terminal {
        transitions,
        result,
        exit,
    } = conclude_documented(
        Some(&exited("failed")),
        Some(&result_document("succeeded")),
        None,
    )
    else {
        panic!("a succeeded result has a result");
    };
    assert_eq!(result, TransportResult::Succeeded);
    assert_eq!(gates(&transitions), [(json!("open"), json!("succeeded"))]);
    assert_eq!(exit.chosen_outcome.as_deref(), Some("failed"));

    // A run that failed and chose its `onFailure` outcome `blocked`.
    let failed = json!({ "result": { "outcome": "failed", "primaryIssue": issue } });
    let TreeConclusion::Terminal {
        transitions,
        result,
        exit,
    } = conclude_documented(Some(&exited("blocked")), Some(&failed), None)
    else {
        panic!("a failed result has a result");
    };
    assert_eq!(
        result,
        TransportResult::Failed {
            primary_issue: issue.clone(),
            diagnostic: None,
        }
    );
    assert_eq!(result.outcome()["primaryIssue"], issue);
    assert_eq!(
        gates(&transitions),
        [
            (json!("open"), json!("executing")),
            (json!("failure_stopped"), json!("failed")),
        ]
    );
    assert_eq!(exit.chosen_outcome.as_deref(), Some("blocked"));

    // A failure without its cause, or an exit with no engine result, is not reported.
    let unclassified = json!({ "result": { "outcome": "failed" } });
    let unsettled = [
        None,
        Some(json!({ "result": {} })),
        Some(result_document("waiting")),
        Some(result_document("continued")),
        Some(json!({
            "outcome": "rejected",
            "diagnostics": [{ "code": "continuation_nodes_unsatisfied" }],
        })),
    ];
    for outcome in ["blocked", "planned", "failed", "landed"] {
        assert_eq!(
            conclude_documented(Some(&exited(outcome)), Some(&unclassified), None),
            TreeConclusion::Unreportable("tree_run_failure_unclassified"),
            "{outcome}"
        );
        for document in &unsettled {
            assert_eq!(
                conclude_documented(Some(&exited(outcome)), document.as_ref(), None),
                TreeConclusion::Unreportable("tree_run_failure_unclassified"),
                "{outcome} {document:?}"
            );
        }
    }

    // The engine's cancellation is the run's, whatever the record names.
    let TreeConclusion::Terminal { result, .. } = conclude_documented(
        Some(&exited("superseded")),
        Some(&result_document("cancelled")),
        Some(CancellationReason::ForceAbort),
    ) else {
        panic!("a cancelled result has a result");
    };
    assert_eq!(
        result,
        TransportResult::Cancelled {
            reason: CancellationReason::ForceAbort
        }
    );

    for (outcome, applied, expected) in [
        (
            "canceled",
            Some(CancellationReason::UserRequest),
            TransportResult::Cancelled {
                reason: CancellationReason::UserRequest,
            },
        ),
        (
            "canceled",
            None,
            TransportResult::Cancelled {
                reason: CancellationReason::UserRequest,
            },
        ),
        (
            "withdrawn",
            None,
            TransportResult::Cancelled {
                reason: CancellationReason::UserRequest,
            },
        ),
        (
            "canceled",
            Some(CancellationReason::ForceAbort),
            TransportResult::Cancelled {
                reason: CancellationReason::ForceAbort,
            },
        ),
    ] {
        // A late withdrawal records `withdrawn` over a result that reads `succeeded`.
        for document in [None, Some(result_document("succeeded"))] {
            let TreeConclusion::Terminal {
                result,
                transitions,
                exit,
            } = conclude_documented(Some(&exited(outcome)), document.as_ref(), applied)
            else {
                panic!("a {outcome} record has a result");
            };
            assert_eq!(result, expected, "{outcome} {applied:?} {document:?}");
            assert_eq!(result.outcome()["outcome"], "cancelled");
            assert_eq!(transitions.last().unwrap()["to"]["state"], "cancelled");
            assert_eq!(exit.chosen_outcome.as_deref(), Some(outcome));
        }
    }

    for state in [
        super::records::RecordState::Waiting,
        super::records::RecordState::Running,
    ] {
        let record = super::records::TreeRecord {
            state,
            outcome: None,
            attempts: 1,
            position: vec![json!("merge")],
            subject: None,
            mirror: Vec::new(),
            earlier_writes: 0,
            exports: Vec::new(),
        };
        assert_eq!(
            conclude(Some(&record), None, Some(CancellationReason::UserRequest)),
            TreeConclusion::Unreportable("tree_run_record_unsettled")
        );
        let TreeConclusion::Terminal { result, exit, .. } = conclude(
            Some(&record),
            None,
            Some(CancellationReason::RunnerShutdown),
        ) else {
            panic!("shutdown interrupts an unsettled record");
        };
        assert_eq!(
            result,
            TransportResult::Interrupted {
                reason: CancellationReason::RunnerShutdown
            }
        );
        assert_eq!(exit.chosen_outcome, None);
    }
}

// A shutdown that stops the run before `create` wrote its record is an
// interruption like any other, with no outcome; with no record and any other end there is
// no truthful result.
#[test]
fn interruption_before_the_run_record_exists_is_reported_interrupted() {
    let reason = CancellationReason::RunnerShutdown;
    let TreeConclusion::Terminal { result, exit, .. } = conclude(None, None, Some(reason)) else {
        panic!("shutdown before the record exists interrupts the attempt");
    };
    assert_eq!(result, TransportResult::Interrupted { reason });
    assert_eq!(exit.chosen_outcome, None);
    for cancellation in [None, Some(CancellationReason::UserRequest)] {
        assert_eq!(
            conclude(None, None, cancellation),
            TreeConclusion::Unreportable("tree_run_record_unavailable")
        );
    }
}

#[test]
fn each_materialized_input_is_one_input_argument() {
    let temporary = tempfile::tempdir().unwrap();
    let directory = temporary.path().join("inputs");
    let inputs = ResolvedInputs::new(BTreeMap::from([
        (
            "ticket".to_owned(),
            ResolvedInput::Text(Arc::from("AUTO-1")),
        ),
        (
            "config".to_owned(),
            ResolvedInput::Json(
                ResolvedJsonInput::from_source(Arc::from(&b"{\"a\":1}"[..])).unwrap(),
            ),
        ),
        (
            "report".to_owned(),
            ResolvedInput::File(ResolvedFile::new(
                Arc::from("text/plain"),
                Arc::from(&b"r"[..]),
            )),
        ),
        (
            "shots".to_owned(),
            ResolvedInput::Attachments(Arc::from([ResolvedAttachment::new(
                Arc::from("image/png"),
                Arc::from(&b"png"[..]),
            )])),
        ),
        (
            "empty".to_owned(),
            ResolvedInput::Attachments(Arc::from([])),
        ),
    ]));
    let arguments = super::stage_inputs(&directory, &inputs)
        .unwrap()
        .into_iter()
        .map(|argument| argument.into_string().unwrap())
        .collect::<Vec<_>>();
    let file = |index: usize| fs::read(&arguments[index]).unwrap();
    assert_eq!(arguments[..2], ["--input-json-file", "config"]);
    assert_eq!(file(2), b"{\"a\":1}");
    assert_eq!(arguments[3..5], ["--input-attachments-empty", "empty"]);
    assert_eq!(arguments[5..8], ["--input-file", "report", "text/plain"]);
    assert_eq!(file(8), b"r");
    assert_eq!(
        arguments[9..12],
        ["--input-attachment", "shots", "image/png"]
    );
    assert_eq!(file(12), b"png");
    assert_eq!(arguments[13..15], ["--input-text-file", "ticket"]);
    assert_eq!(file(15), b"AUTO-1");
    assert_eq!(arguments.len(), 16);
}

/// Leaves `bytes` as `<run>/<file>` in the fixture's stage `name`, `run` relative to the
/// run directory.
fn stage(log: &Path, name: &str, run: &str, file: &str, bytes: &[u8]) {
    let directory = log.join("stages").join(name).join(run);
    fs::create_dir_all(&directory).unwrap();
    fs::write(directory.join(file), bytes).unwrap();
}

/// Stages a `state.json` whose attempts, numbered as given, hold `steps`.
fn stage_state(log: &Path, name: &str, run: &str, attempts: &[(u64, Vec<Value>)]) {
    let attempts = attempts
        .iter()
        .map(|(number, steps)| {
            json!({
                "attemptNumber": number,
                "state": "running",
                "progress": { "steps": steps, "outstandingActions": [] },
            })
        })
        .collect::<Vec<_>>();
    let state = json!({ "schemaVersion": 1, "currentAttemptNumber": 1, "attempts": attempts });
    stage(
        log,
        name,
        run,
        "state.json",
        &serde_json::to_vec(&state).unwrap(),
    );
}

/// Stages a child run at `run`: the `run.json` that makes a `children/` entry a run
/// directory and a `state.json` whose attempts hold `steps`.
fn stage_child_run(log: &Path, name: &str, run: &str, attempts: &[(u64, Vec<Value>)]) {
    stage(
        log,
        name,
        run,
        "run.json",
        b"{\"state\":\"running\",\"outcome\":null,\"attempts\":1,\"position\":[]}\n",
    );
    stage_state(log, name, run, attempts);
}

fn step(id: &str, state: &str) -> Value {
    json!({ "id": id, "role": "command", "state": state })
}

/// A step observation as the wire writes it.
fn observed(run: Value, attempt: u64, step: &str, state: &str) -> Value {
    json!({ "run": run, "runAttempt": attempt, "step": step, "state": state })
}

/// The step observations of each progress report among `reports`, by progress sequence.
fn step_frames(reports: &[ExecutionReport]) -> Vec<(u64, Vec<Value>)> {
    reports
        .iter()
        .filter_map(|report| match report {
            ExecutionReport::TreeProgress {
                progress_sequence,
                progress,
                ..
            } => Some((
                *progress_sequence,
                progress
                    .steps
                    .iter()
                    .map(|observation| {
                        let run = observation
                            .run
                            .iter()
                            .map(|element| {
                                let mut value =
                                    json!({ "step": element.step, "ordinal": element.ordinal });
                                if let Some(item) = element.item {
                                    value["item"] = json!(item);
                                }
                                value
                            })
                            .collect();
                        observed(
                            Value::Array(run),
                            observation.run_attempt,
                            &observation.step,
                            observation.state.as_str(),
                        )
                    })
                    .collect(),
            )),
            _ => None,
        })
        .collect()
}

fn reported_steps(reports: &[ExecutionReport]) -> Vec<Value> {
    step_frames(reports)
        .into_iter()
        .flat_map(|(_, steps)| steps)
        .collect()
}

#[tokio::test]
async fn settled_tree_steps_record_the_engine_intervals_once() {
    let (recorder, capture) = crate::telemetry::test_recorder("rbt_fixture");
    let mut fixture = fixture_recording(
        TREE_DIGEST,
        "running",
        "null",
        &[("TREE_TEST_RESUMES", "continue")],
        Some(recorder),
    );
    use_fixture_sleeper(&mut fixture.manager);
    let started = "2026-07-23T00:00:05Z";
    let settled = "2026-07-23T00:00:15Z";
    let timed_step = |id, state, started, settled| json!({ "id": id, "state": state, "startedAt": started, "settledAt": settled });
    let state = json!({
        "schemaVersion": 1,
        "currentAttemptNumber": 1,
        "attempts": [{
            "attemptNumber": 1,
            "progress": {
                "steps": [
                    timed_step("design", "succeeded", started, settled),
                    timed_step("earlier", "succeeded", "2026-07-22T00:00:00Z", "2026-07-22T00:00:10Z"),
                    timed_step("invalid", "failed", "invalid", settled),
                    timed_step("badEnd", "failed", started, "invalid"),
                    { "id": "inherited", "state": "inherited", "settledAt": settled },
                ],
                "invocations": [
                    { "stepId": "design", "nodeRole": "step", "startedAt": started, "finishedAt": "2026-07-23T00:00:07Z" },
                    { "stepId": "design", "nodeRole": "step", "startedAt": "2026-07-23T00:00:08Z", "finishedAt": "2026-07-23T00:00:11Z" },
                    { "stepId": "design", "nodeRole": "step", "startedAt": "2026-07-23T00:00:12Z" },
                    { "stepId": "design", "nodeRole": "finalizer", "startedAt": started, "finishedAt": settled },
                ],
            },
            "finalization": {
                "finalizers": [timed_step("cleanup", "cancelled", "2026-07-23T00:00:15Z", "2026-07-23T00:00:16Z")],
            },
        }],
    });
    stage(
        &fixture.log,
        "create",
        "",
        "state.json",
        &serde_json::to_vec(&state).unwrap(),
    );
    stage_child_run(
        &fixture.log,
        "create",
        "children/design/000002/000001",
        &[(
            3,
            vec![timed_step(
                "review",
                "failed",
                started,
                "2026-07-23T00:00:07Z",
            )],
        )],
    );
    fs::write(fixture.log.join("proceed"), b"").unwrap();
    let reports = execute(&mut fixture).await;
    assert_eq!(chosen_outcome(&reports).as_deref(), Some("landed"));

    let run = capture.event("runner.run");
    let events = capture
        .events()
        .into_iter()
        .filter(|event| event["event.name"] == "runner.tree_step")
        .collect::<Vec<_>>();
    assert_eq!(events.len(), 3, "{events:?}");
    for event in &events {
        assert_eq!(event["um.run.id"], fixture.offer.run_id);
        assert_eq!(event["um.assignment.id"], fixture.offer.assignment_id);
        assert_eq!(event["um.attempt.id"], fixture.offer.attempt_id);
        assert_eq!(event["parent_span_id"], run["span_id"]);
    }
    let event_for = |step| {
        events
            .iter()
            .find(|event| event["um.step.id"] == step)
            .unwrap()
    };
    let design = event_for("design");
    assert_eq!(design["um.step.role"], "ordinary");
    assert_eq!(design["um.tree.run_depth"], 0);
    assert!(!design.contains_key("um.tree.run_path"));
    assert_eq!(design["um.tree.run_attempt"], 1);
    assert_eq!(design["um.outcome"], "success");
    assert_eq!(design["duration_ms"], 10_000);
    assert_eq!(design["um.tree_step.invocation_ms"], 5_000);
    assert_eq!(design["um.tree_step.invocation_count"], 2);

    let review = event_for("review");
    assert_eq!(review["um.step.role"], "ordinary");
    assert_eq!(review["um.tree.run_depth"], 1);
    assert_eq!(review["um.tree.run_path"], "design[2].1");
    assert_eq!(review["um.tree.run_attempt"], 3);
    assert_eq!(review["um.outcome"], "failure");
    assert_eq!(review["error.type"], "tree_step_failed");
    assert_eq!(review["duration_ms"], 2_000);

    let cleanup = event_for("cleanup");
    assert_eq!(cleanup["um.step.role"], "finalizer");
    assert_eq!(cleanup["um.tree.run_depth"], 0);
    assert!(!cleanup.contains_key("um.tree.run_path"));
    assert_eq!(cleanup["um.tree.run_attempt"], 1);
    assert_eq!(cleanup["um.outcome"], "cancelled");
    assert_eq!(cleanup["duration_ms"], 1_000);
    assert!(!cleanup.contains_key("um.tree_step.invocation_ms"));
    assert!(!cleanup.contains_key("um.tree_step.invocation_count"));
}

#[tokio::test]
async fn tree_records_carry_the_workflow_name_and_the_first_live_root_step_wait() {
    const NAMED_TREE: &[TreeFile] = &[TreeFile {
        path: "workflow.yaml",
        bytes: br#"schemaVersion: 1
name: latencyFixture
steps:
  build: {kind: cmd, command: {argv: ['true']}}
  review: {kind: cmd, dependsOn: [build], command: {argv: ['true']}}
"#,
        executable: false,
    }];
    let (recorder, capture) = crate::telemetry::test_recorder("rbt_fixture");
    let mut fixture = fixture_sourced(
        TREE_DIGEST,
        "running",
        "null",
        &[("TREE_TEST_RESUMES", "continue")],
        Some(recorder),
        tuned(super::command::SHORT_COMMAND_BOUND),
        fixture_source_broker,
        NAMED_TREE,
    );
    use_fixture_sleeper(&mut fixture.manager);
    stage_state(
        &fixture.log,
        "create",
        "",
        &[(
            1,
            vec![
                json!({ "id": "design", "state": "running", "startedAt": "2026-07-23T00:00:05Z" }),
                json!({ "id": "earlier", "state": "succeeded", "startedAt": "2026-07-22T00:00:00Z", "settledAt": "2026-07-22T00:00:01Z" }),
            ],
        )],
    );
    stage_child_run(
        &fixture.log,
        "create",
        "children/design/000001",
        &[(
            1,
            vec![
                json!({ "id": "review", "state": "succeeded", "startedAt": "2026-07-23T00:00:02Z", "settledAt": "2026-07-23T00:00:04Z" }),
            ],
        )],
    );
    stage_state(
        &fixture.log,
        "landed",
        "",
        &[(
            2,
            vec![
                json!({ "id": "build", "state": "succeeded", "startedAt": "2026-07-23T00:00:08Z", "settledAt": "2026-07-23T00:00:09Z" }),
            ],
        )],
    );

    assert_eq!(
        prepare_offered(&mut fixture.manager, &fixture.offer).await,
        None
    );
    let (_, private) = accepted_roots(&fixture.manager);
    let layout = super::TreeLayout::under(&private);
    let workflow_name = useful_execution::validate_workflow_tree(&layout.tree)
        .unwrap()
        .name
        .unwrap();
    let definition = fs::read_dir(layout.home.join("workflows"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path()
        .join("definition.json");
    fs::write(&definition, json!({ "name": workflow_name }).to_string()).unwrap();

    start_offered(&mut fixture.manager, &fixture.offer).spawn();
    wait_for_reports(&mut fixture.manager, |reports| {
        reported_steps(reports).contains(&observed(json!([]), 1, "design", "running"))
    })
    .await;
    fs::write(&definition, b"{\"name\":\"changed\"}").unwrap();
    fs::write(fixture.log.join("proceed"), b"").unwrap();
    let reports = finished_reports(&mut fixture.manager).await;
    assert_eq!(chosen_outcome(&reports).as_deref(), Some("landed"));

    let execution = capture.event("runner.run.execution");
    assert_eq!(execution["um.tree.first_step_wait_ms"], 5_000);
    assert_eq!(execution["um.workflow.name"], workflow_name);
    let run = capture.event("runner.run");
    assert_eq!(run["um.workflow.name"], workflow_name);
    assert_eq!(run["um.run.chosen_outcome"], "landed");
    let teardown = capture.event("runner.run.teardown");
    assert_eq!(teardown["um.workflow.name"], workflow_name);
    assert_eq!(teardown["um.run.chosen_outcome"], "landed");
    let mut tree_steps = Vec::new();
    for event in capture.events() {
        if event["event.name"] != "runner.run.execution" {
            assert!(!event.contains_key("um.tree.first_step_wait_ms"));
        }
        if event["event.name"] == "runner.tree_step" {
            assert_eq!(event["um.workflow.name"], workflow_name);
            tree_steps.push(event["um.step.id"].as_str().unwrap().to_owned());
        }
    }
    tree_steps.sort();
    assert_eq!(tree_steps, ["build", "review"]);
}

#[tokio::test]
async fn first_progress_reports_the_steps_of_the_run_and_its_child_runs() {
    let mut fixture = fixture_with(
        TREE_DIGEST,
        "running",
        "null",
        &[("TREE_TEST_RESUMES", "continue")],
    );
    stage_state(
        &fixture.log,
        "create",
        "",
        &[(1, vec![step("design", "running"), step("build", "pending")])],
    );
    stage_child_run(
        &fixture.log,
        "create",
        "children/design/000001",
        &[(1, vec![step("plan", "succeeded"), step("write", "running")])],
    );
    fs::write(fixture.log.join("proceed"), b"").unwrap();
    let reports = execute(&mut fixture).await;

    assert_eq!(
        progress(&reports).first(),
        Some(&(1, 1, "running", json!(["build"])))
    );
    let child = json!([{ "step": "design", "ordinal": 1 }]);
    let frames = step_frames(&reports);
    assert_eq!(
        frames[0],
        (
            1,
            vec![
                observed(json!([]), 1, "design", "running"),
                observed(json!([]), 1, "build", "pending"),
                observed(child.clone(), 1, "plan", "succeeded"),
                observed(child, 1, "write", "running"),
            ]
        )
    );
    // Nothing changed after the first report; later reports carry the root alone.
    assert!(frames[1..].iter().all(|(_, steps)| steps.is_empty()));
    assert_eq!(chosen_outcome(&reports).as_deref(), Some("landed"));
}

#[tokio::test]
async fn later_progress_carries_only_changed_steps_under_their_engine_attempt() {
    let mut fixture = fixture_with(
        TREE_DIGEST,
        "waiting",
        "null",
        &[
            ("TREE_TEST_WAIT_KIND", "approval"),
            ("TREE_TEST_WAIT_SOURCE", "um"),
            ("TREE_TEST_RESUMES", "held held continue"),
        ],
    );
    let first = vec![step("design", "succeeded"), step("merge", "succeeded")];
    stage_state(
        &fixture.log,
        "create",
        "",
        &[(
            1,
            vec![step("design", "succeeded"), step("merge", "running")],
        )],
    );
    stage_state(&fixture.log, "resume1", "", &[(1, first.clone())]);
    // The second `resume` changes nothing; the third goes back to `merge` as attempt 2.
    stage_state(
        &fixture.log,
        "resume3",
        "",
        &[(1, first.clone()), (2, vec![step("merge", "running")])],
    );
    stage_state(
        &fixture.log,
        "landed",
        "",
        &[(1, first), (2, vec![step("merge", "succeeded")])],
    );
    start(&mut fixture).await;
    let approvals = [
        "rct_01k0z6r1w8f4jy2m7q9v3x5acr",
        "rct_01k0z6r1w8f4jy2m7q9v3x5acs",
        "rct_01k0z6r1w8f4jy2m7q9v3x5act",
    ];
    for (reported, approval) in (1..=2).zip(approvals) {
        wait_for_reports(&mut fixture.manager, |reports| {
            step_frames(reports).len() == reported
        })
        .await;
        send_control(&mut fixture, approval, resolving("approve", "approval"));
    }
    while resumes(&fixture.log) < 2 {
        crate::service::Sleeper::sleep(&crate::service::TokioSleeper, Duration::from_millis(10))
            .await;
    }
    send_control(&mut fixture, approvals[2], resolving("approve", "approval"));
    let merging = observed(json!([]), 2, "merge", "running");
    wait_for_reports(&mut fixture.manager, |reports| {
        reported_steps(reports).contains(&merging)
    })
    .await;
    fs::write(fixture.log.join("proceed"), b"").unwrap();
    let reports = finished_reports(&mut fixture.manager).await;

    let roots = progress(&reports);
    let frames = step_frames(&reports);
    assert_eq!(
        roots[..2],
        [
            (1, 1, "waiting", json!(["merge"])),
            (2, 1, "waiting", json!(["merge"])),
        ]
    );
    assert_eq!(
        frames[1].1,
        [observed(json!([]), 1, "merge", "succeeded")],
        "a changed step alone restates the root"
    );
    // The unchanged second `resume` sent nothing: every later report is attempt 2's.
    assert!(
        roots[2..]
            .iter()
            .all(|(_, attempt, state, position)| *attempt == 2
                && *state == "running"
                && *position == json!(["merge"])),
        "{roots:#?}"
    );
    assert_eq!(
        roots
            .iter()
            .map(|(sequence, ..)| *sequence)
            .collect::<Vec<_>>(),
        (1..=roots.len() as u64).collect::<Vec<_>>()
    );
    assert_eq!(
        reported_steps(&reports),
        [
            observed(json!([]), 1, "design", "succeeded"),
            observed(json!([]), 1, "merge", "running"),
            observed(json!([]), 1, "merge", "succeeded"),
            merging,
            observed(json!([]), 2, "merge", "succeeded"),
        ]
    );
    assert_eq!(chosen_outcome(&reports).as_deref(), Some("landed"));
}

/// The `wait` of each encoded `tree_progress` frame among `reports` that carries one, as
/// Cloud reads it, beside the frame's step observations.
fn reported_waits(reports: &[ExecutionReport], offer: &AssignmentOffer) -> Vec<(Value, Value)> {
    reports
        .iter()
        .map(|report| encoded_frame(report, offer))
        .filter(|frame| frame["type"] == "tree_progress" && !frame["payload"]["wait"].is_null())
        .map(|mut frame| {
            (
                frame["payload"]["wait"].take(),
                frame["payload"]["steps"].take(),
            )
        })
        .collect()
}

/// A control answering the fixture's `answer` wait.
fn answering(id: &str) -> Value {
    json!({
        "kind": "answer",
        "wait": {"kind": "answer", "since": WAIT_SINCE},
        "answers": [{"question": id, "text": "Yes."}],
    })
}

// An `answer` wait's report carries the questions its payload asks, whole or not at all, and
// the run goes on either way; another kind's carries none.
#[tokio::test]
async fn waiting_report_carries_the_questions_of_an_answer_wait_whole_or_not_at_all() {
    let many = (1..=65)
        .map(|n| json!({ "id": format!("q{n}"), "text": "?" }))
        .collect::<Vec<_>>();
    let cases = [
        (
            "answer",
            json!({"questions": [
                {"question": "A", "default": "x"},
                {"question": "B", "default": "y"},
            ]}),
            Some(json!([{ "id": "1", "text": "A" }, { "id": "2", "text": "B" }])),
        ),
        (
            "answer",
            json!({"questions": "Which scope?"}),
            Some(json!([{ "id": "1", "text": "Which scope?" }])),
        ),
        ("answer", json!({"questions": []}), Some(json!([]))),
        ("answer", json!({ "questions": many }), None),
        (
            "answer",
            json!({"questions": [{"id": "scope", "text": "A\u{0}B"}]}),
            None,
        ),
        (
            "approval",
            json!({"questions": [{"id": "scope", "text": "A"}]}),
            None,
        ),
    ];
    for (kind, payload, questions) in cases {
        let payload = payload.to_string();
        let mut fixture =
            control_wait_fixture(kind, &[("TREE_TEST_WAIT_PAYLOAD", payload.as_str())]);
        start(&mut fixture).await;
        wait_for_waiting(&mut fixture).await;
        let control = if kind == "answer" {
            answering("1")
        } else {
            resolving("approve", kind)
        };
        send_control(&mut fixture, CONTROL_ID, control);
        let reports = finished_reports(&mut fixture.manager).await;

        let mut expected = json!({ "kind": kind, "since": WAIT_SINCE, "step": ["merge"] });
        if let Some(questions) = questions {
            expected["questions"] = questions;
        }
        let waits = reported_waits(&reports, &fixture.offer);
        assert!(!waits.is_empty(), "{payload}: {reports:#?}");
        for (wait, _) in &waits {
            assert_eq!(wait, &expected, "{payload}");
        }
        let Some(ExecutionReport::TreeFinished { outcome, .. }) = reports.last() else {
            panic!("expected a tree finish: {reports:#?}");
        };
        assert_eq!(outcome["outcome"], "succeeded", "{payload}");
    }
}

/// The engine's `failedChild` record of a stage whose `draftPr` step failed executing.
fn failed_child_record() -> Value {
    json!({
        "outcome": "failed",
        "primaryIssue": {
            "node": {"id": "draftPr", "role": "step"},
            "state": "failed",
            "detail": {"phase": "execution", "code": "command_exit", "exitCode": 1},
        },
    })
}

/// The `failedChild` a wait whose payload holds `failed_child_record` reports.
fn reported_failed_child() -> Value {
    json!({
        "outcome": "failed",
        "node": {"id": "draftPr", "role": "step"},
        "state": "failed",
        "phase": "execution",
        "code": "command_exit",
    })
}

// A wait's report carries the failed child its payload records, reduced and whole or not at
// all, on a wait of any kind, and the run goes on either way.
#[tokio::test]
async fn waiting_report_carries_the_failed_child_of_a_wait_whole_or_not_at_all() {
    let with = |change: &dyn Fn(&mut Value)| {
        let mut record = failed_child_record();
        change(&mut record);
        json!({ "failedChild": record })
    };
    let finalizer = with(&|record| {
        record["item"] = json!(2);
        record["primaryIssue"]["node"] = json!({"id": "draftPr", "role": "finalizer"});
    });
    let mut finalizer_child = reported_failed_child();
    finalizer_child["node"]["role"] = json!("finalizer");
    let blocked = json!({"failedChild": {
        "outcome": "failed",
        "primaryIssue": {
            "node": {"id": "publish", "role": "step"},
            "state": "blocked",
            "detail": {
                "code": "prerequisites_unsatisfied",
                "prerequisites": [{"kind": "body", "ref": "outputs.produce.payload"}],
            },
        },
    }});
    let cases = [
        (
            "repair",
            json!({ "failedChild": failed_child_record() }),
            Some(reported_failed_child()),
        ),
        ("repair", finalizer, Some(finalizer_child)),
        (
            "repair",
            blocked,
            Some(json!({
                "outcome": "failed",
                "node": {"id": "publish", "role": "step"},
                "state": "blocked",
            })),
        ),
        ("repair", json!({}), None),
        (
            "repair",
            json!({"failedChild": "the child's own export"}),
            None,
        ),
        ("repair", with(&|record| record["extra"] = json!(1)), None),
        (
            "repair",
            with(&|record| record["outcome"] = json!("Not-A-Slug")),
            None,
        ),
        (
            "repair",
            with(&|record| record["primaryIssue"]["node"]["id"] = json!("draft-pr")),
            None,
        ),
        (
            "answer",
            json!({"questions": [{"question": "A"}], "failedChild": failed_child_record()}),
            Some(reported_failed_child()),
        ),
    ];
    for (kind, payload, failed_child) in cases {
        let payload = payload.to_string();
        let mut fixture =
            control_wait_fixture(kind, &[("TREE_TEST_WAIT_PAYLOAD", payload.as_str())]);
        start(&mut fixture).await;
        wait_for_waiting(&mut fixture).await;
        let control = if kind == "answer" {
            answering("1")
        } else {
            resolving("retry", kind)
        };
        send_control(&mut fixture, CONTROL_ID, control);
        let reports = finished_reports(&mut fixture.manager).await;

        let mut expected = json!({ "kind": kind, "since": WAIT_SINCE, "step": ["merge"] });
        if kind == "answer" {
            expected["questions"] = json!([{ "id": "1", "text": "A" }]);
        }
        if let Some(failed_child) = failed_child {
            expected["failedChild"] = failed_child;
        }
        let waits = reported_waits(&reports, &fixture.offer);
        assert!(!waits.is_empty(), "{payload}: {reports:#?}");
        for (wait, _) in &waits {
            assert_eq!(wait, &expected, "{payload}");
        }
        let Some(ExecutionReport::TreeFinished { outcome, .. }) = reports.last() else {
            panic!("expected a tree finish: {reports:#?}");
        };
        assert_eq!(outcome["outcome"], "succeeded", "{payload}");
    }
}

// A report sent for steps alone restates the wait's questions and failed child with the
// root it restates.
#[tokio::test]
async fn report_for_steps_alone_restates_the_questions_of_the_wait() {
    let payload = json!({
        "questions": [
            {"id": "scope", "text": "A"},
            {"id": "q2", "text": "B"},
        ],
        "failedChild": failed_child_record(),
    })
    .to_string();
    let mut fixture = fixture_with(
        TREE_DIGEST,
        "waiting",
        "null",
        &[
            ("TREE_TEST_WAIT_KIND", "answer"),
            ("TREE_TEST_WAIT_SOURCE", "um"),
            ("TREE_TEST_WAIT_PAYLOAD", payload.as_str()),
            ("TREE_TEST_RESUMES", "held continue"),
        ],
    );
    stage_state(
        &fixture.log,
        "create",
        "",
        &[(1, vec![step("merge", "running")])],
    );
    stage_state(
        &fixture.log,
        "resume1",
        "",
        &[(1, vec![step("merge", "succeeded")])],
    );
    fs::write(fixture.log.join("proceed"), b"").unwrap();
    start(&mut fixture).await;
    wait_for_reports(&mut fixture.manager, |reports| {
        step_frames(reports).len() == 1
    })
    .await;
    send_control(&mut fixture, CONTROL_ID, answering("scope"));
    let merged = observed(json!([]), 1, "merge", "succeeded");
    wait_for_reports(&mut fixture.manager, |reports| {
        reported_steps(reports).contains(&merged)
    })
    .await;
    send_control(
        &mut fixture,
        "rct_01k0z6r1w8f4jy2m7q9v3x5acs",
        answering("q2"),
    );
    let reports = finished_reports(&mut fixture.manager).await;

    let expected = json!({
        "kind": "answer",
        "since": WAIT_SINCE,
        "step": ["merge"],
        "questions": [{ "id": "scope", "text": "A" }, { "id": "q2", "text": "B" }],
        "failedChild": reported_failed_child(),
    });
    let waits = reported_waits(&reports, &fixture.offer);
    assert_eq!(
        waits,
        [
            (
                expected.clone(),
                json!([observed(json!([]), 1, "merge", "running")])
            ),
            (expected, json!([merged])),
        ]
    );
    assert_eq!(chosen_outcome(&reports).as_deref(), Some("landed"));
}

#[tokio::test]
async fn run_ending_in_its_first_command_flushes_its_steps_split_at_64_a_report() {
    let mut fixture = fixture(TREE_DIGEST, "exited", "\"planned\"");
    let mut root = (0..70)
        .map(|index| step(&format!("step{index}"), "succeeded"))
        .collect::<Vec<_>>();
    root[0]["startedAt"] = json!("2026-01-01T00:00:00Z");
    stage_state(&fixture.log, "create", "", &[(1, root)]);
    stage(
        &fixture.log,
        "create",
        "children/implement/000002",
        "notes.txt",
        b"an element holds runs, not records\n",
    );
    stage_child_run(
        &fixture.log,
        "create",
        "children/implement/000002/000001",
        &[(1, vec![step("build", "failed")])],
    );
    let reports = execute(&mut fixture).await;

    assert_eq!(
        progress(&reports),
        [
            (1, 1, "running", json!([])),
            (2, 1, "running", json!([])),
            (3, 1, "running", json!([])),
        ]
    );
    let frames = step_frames(&reports);
    assert_eq!(
        frames
            .iter()
            .map(|(_, steps)| steps.len())
            .collect::<Vec<_>>(),
        [0, 64, 7]
    );
    let mut expected = (0..70)
        .map(|index| observed(json!([]), 1, &format!("step{index}"), "succeeded"))
        .collect::<Vec<_>>();
    expected.push(observed(
        json!([{ "step": "implement", "item": 2, "ordinal": 1 }]),
        1,
        "build",
        "failed",
    ));
    assert_eq!(reported_steps(&reports), expected);
    let last_progress = reports
        .iter()
        .rposition(|report| matches!(report, ExecutionReport::TreeProgress { .. }))
        .unwrap();
    assert_eq!(
        last_progress, 3,
        "the steps precede the transitions: {reports:#?}"
    );
    assert_eq!(terminal_count(&reports), 1);
    assert_eq!(chosen_outcome(&reports).as_deref(), Some("planned"));
}

// The runner tells a child run from a fan-out element as the engine does, by `run.json`.
// An entry of `children/<step>/` that holds a `state.json` and no run record is an
// element, so the run beneath it is element 1's.
#[tokio::test]
async fn entry_without_a_run_record_is_a_fan_out_element_as_the_engine_reads_it() {
    let mut fixture = fixture(TREE_DIGEST, "exited", "\"planned\"");
    stage_state(
        &fixture.log,
        "create",
        "children/build/000001",
        &[(1, vec![step("stray", "running")])],
    );
    stage_child_run(
        &fixture.log,
        "create",
        "children/build/000001/000001",
        &[(1, vec![step("compile", "succeeded")])],
    );
    stage_child_run(
        &fixture.log,
        "create",
        "children/design/000001",
        &[(1, vec![step("plan", "succeeded")])],
    );
    let reports = execute(&mut fixture).await;

    let home = logged_lines(&fixture.log, "create.env")
        .into_iter()
        .find_map(|line| line.strip_prefix("USEFUL_HOME=").map(PathBuf::from))
        .unwrap();
    let run =
        home.join("workflows/def_01k0z6r1w8f4jy2m7q9v3x5loc/runs/run_01k0z6r1w8f4jy2m7q9v3x5loc");
    let engine = useful_execution::child_run_directories(&run)
        .unwrap()
        .into_iter()
        .map(|child| json!([{ "step": child.step, "item": child.item, "ordinal": child.ordinal }]))
        .collect::<Vec<_>>();
    let reported = reported_steps(&reports);
    assert_eq!(
        reported,
        [
            observed(
                json!([{ "step": "build", "item": 1, "ordinal": 1 }]),
                1,
                "compile",
                "succeeded"
            ),
            observed(
                json!([{ "step": "design", "ordinal": 1 }]),
                1,
                "plan",
                "succeeded"
            ),
        ]
    );
    assert_eq!(
        reported
            .iter()
            .map(|observation| {
                let mut run = observation["run"].clone();
                run[0]["item"] = observation["run"][0]
                    .get("item")
                    .cloned()
                    .unwrap_or(Value::Null);
                run
            })
            .collect::<Vec<_>>(),
        engine
    );
    assert_eq!(chosen_outcome(&reports).as_deref(), Some("planned"));
}

// A runner reports SC-WFROUTE-1's nested run with the frames it has. The root's records carry the
// nested stage's position and its carried wait, the step reader finds the stage under its nested
// run, and a control naming the wait by kind and since resolves it; every frame encodes under the
// closed protocol schema.
#[tokio::test]
async fn nested_run_is_reported_and_answered_with_the_frames_it_has() {
    let path = json!(["outer", { "item": 2 }, "ask"]);
    let position = path.to_string();
    let mut fixture = control_wait_fixture(
        "answer",
        &[
            ("TREE_TEST_POSITION", position.as_str()),
            ("TREE_TEST_THEN", "outer"),
        ],
    );
    let log = fixture.log.clone();
    fs::remove_file(log.join("proceed")).unwrap();
    // The records the engine writes while element 2's `ask` stage runs: each element's
    // nested run under `children/outer/<n>/`, its stages under its own `children/`.
    let element = |item: u64| format!("children/outer/{item:06}/000001");
    let asking = |ordinal: u64| format!("{}/children/ask/{ordinal:06}", element(2));
    let root_waiting = vec![step("outer", "not_run"), step("finish", "not_run")];
    let first_ask = vec![step("ask", "succeeded"), step("work", "pending")];
    stage_state(
        &log,
        "create",
        "",
        &[(1, vec![step("outer", "running"), step("finish", "pending")])],
    );
    stage_child_run(
        &log,
        "create",
        &element(1),
        &[(1, vec![step("ask", "succeeded"), step("work", "succeeded")])],
    );
    stage_child_run(
        &log,
        "create",
        &element(2),
        &[(1, vec![step("ask", "running"), step("work", "pending")])],
    );
    stage_child_run(
        &log,
        "create",
        &asking(1),
        &[(1, vec![step("draft", "running")])],
    );
    // The answer continues the nested run in place from `ask`, with a fresh stage.
    stage_state(
        &log,
        "resume1",
        "",
        &[
            (1, root_waiting),
            (2, vec![step("outer", "running"), step("finish", "pending")]),
        ],
    );
    stage_state(
        &log,
        "resume1",
        &element(2),
        &[(1, first_ask), (2, vec![step("ask", "running")])],
    );
    stage_child_run(
        &log,
        "resume1",
        &asking(2),
        &[(1, vec![step("draft", "running")])],
    );
    fs::write(log.join("running"), b"").unwrap();
    start(&mut fixture).await;

    let nested = |item: u64| json!({ "step": "outer", "item": item, "ordinal": 1 });
    let drafting = |ordinal: u64| {
        observed(
            json!([nested(2), { "step": "ask", "ordinal": ordinal }]),
            1,
            "draft",
            "running",
        )
    };
    wait_for_reports(&mut fixture.manager, |reports| {
        progress(reports)
            .iter()
            .any(|(_, attempt, state, position)| {
                (*attempt, *state, position) == (1, "running", &path)
            })
            && reported_steps(reports).contains(&drafting(1))
    })
    .await;
    fs::remove_file(log.join("running")).unwrap();
    wait_for_waiting(&mut fixture).await;
    let answer = json!({
        "kind": "answer",
        "wait": {"kind": "answer", "since": WAIT_SINCE},
        "answers": [{"question": "1", "text": "Take the first way."}],
    });
    send_control(&mut fixture, CONTROL_ID, answer);
    wait_for_reports(&mut fixture.manager, |reports| {
        progress(reports)
            .iter()
            .any(|(_, attempt, state, position)| {
                (*attempt, *state, position) == (2, "running", &path)
            })
            && reported_steps(reports).contains(&drafting(2))
    })
    .await;
    fs::write(log.join("proceed"), b"").unwrap();
    let reports = finished_reports(&mut fixture.manager).await;

    // The control resolved the carried wait: applied, its answer recorded against the
    // root, and the run resumed once.
    assert_eq!(
        control_applications(&reports),
        [applied(CONTROL_ID, "recorded")]
    );
    let commands = logged_lines(&log, "control.args");
    assert_eq!(commands.len(), 1, "{commands:#?}");
    assert!(
        commands[0].starts_with("workflow run answer ")
            && commands[0].contains("/runs/run_01k0z6r1w8f4jy2m7q9v3x5loc --question=1 "),
        "{commands:#?}"
    );
    assert_eq!(order(&log), ["answer", "resume"]);
    assert_eq!(chosen_outcome(&reports).as_deref(), Some("landed"));

    // What Cloud reads: each report as the frame the runner encodes.
    let frames = reports
        .iter()
        .map(|report| encoded_frame(report, &fixture.offer))
        .collect::<Vec<_>>();
    let roots = frames
        .iter()
        .filter(|frame| frame["type"] == "tree_progress")
        .map(|frame| &frame["payload"])
        .map(|payload| {
            (
                payload["attempt"].clone(),
                payload["state"].clone(),
                payload["position"].clone(),
                payload["wait"].clone(),
            )
        })
        .collect::<Vec<_>>();
    // An empty payload asks one question, which any id answers.
    let waiting = json!({
        "kind": "answer",
        "since": WAIT_SINCE,
        "step": path,
        "questions": [{ "id": "1" }],
    });
    let mut distinct = roots.clone();
    distinct.dedup();
    assert_eq!(
        distinct,
        [
            (json!(1), json!("running"), path.clone(), Value::Null),
            (json!(1), json!("waiting"), path.clone(), waiting),
            (json!(2), json!("running"), path.clone(), Value::Null),
        ]
    );
    let observations = frames
        .iter()
        .filter(|frame| frame["type"] == "tree_progress")
        .flat_map(|frame| {
            frame["payload"]["steps"]
                .as_array()
                .cloned()
                .unwrap_or_default()
        })
        .collect::<Vec<_>>();
    for expected in [
        observed(json!([nested(2)]), 1, "ask", "running"),
        drafting(1),
        observed(json!([nested(2)]), 2, "ask", "running"),
        drafting(2),
    ] {
        assert!(
            observations.contains(&expected),
            "{expected} not among {observations:#?}"
        );
    }
}

#[tokio::test]
async fn unreadable_state_records_report_nothing_and_leave_the_outcome() {
    let mut fixture = fixture(TREE_DIGEST, "exited", "\"planned\"");
    stage(
        &fixture.log,
        "create",
        "",
        "state.json",
        b"{\"attempts\": [",
    );
    stage(
        &fixture.log,
        "create",
        "children/design/000001",
        "run.json",
        b"{}\n",
    );
    stage_child_run(
        &fixture.log,
        "create",
        "children/design/000002",
        &[(
            1,
            vec![
                step("write", "succeeded"),
                step("Write", "succeeded"),
                step("review", "exploded"),
            ],
        )],
    );
    let reports = execute(&mut fixture).await;

    assert_eq!(
        reported_steps(&reports),
        [observed(
            json!([{ "step": "design", "ordinal": 2 }]),
            1,
            "write",
            "succeeded"
        )]
    );
    assert_eq!(terminal_count(&reports), 1);
    assert_eq!(chosen_outcome(&reports).as_deref(), Some("planned"));
}

// A long backlog can hold both step observations and the run's own final report.
#[tokio::test]
async fn a_long_report_backlog_keeps_step_observations_and_the_final_result() {
    let (recorder, capture) = crate::telemetry::test_recorder("rbt_fixture");
    let mut fixture = fixture_recording(TREE_DIGEST, "exited", "\"planned\"", &[], Some(recorder));
    let mut build = step("build", "succeeded");
    build["startedAt"] = json!("2026-07-23T00:00:05Z");
    stage_state(&fixture.log, "create", "", &[(1, vec![build])]);
    assert_eq!(
        prepare_offered(&mut fixture.manager, &fixture.offer).await,
        None
    );
    enqueue_transitions(&fixture.manager, 2_000);
    start_offered(&mut fixture.manager, &fixture.offer).spawn();
    let reports = finished_reports(&mut fixture.manager).await;

    assert!(!step_frames(&reports).is_empty());
    // The resume steps are root news first, and the step report after it restates them.
    assert_eq!(
        progress_resume_steps(&reports),
        [(1, Some(vec!["build"])), (1, Some(vec!["build"]))]
    );
    assert_eq!(terminal_count(&reports), 1);
    assert_eq!(chosen_outcome(&reports).as_deref(), Some("planned"));
    let run = capture.event("runner.run");
    assert_eq!(run["um.run.result"], "succeeded");
    assert_eq!(run.get("um.run.step_report_refusal"), None);
    assert_eq!(run.get("um.executor_fault.reason"), None);
}

// A `mirror/` the runner cannot read, here beside a valid write, reports no writes and
// requests no release, and the run event records the read failure's class.
#[tokio::test]
async fn unreadable_mirror_reports_no_writes_and_is_recorded_on_the_run_event() {
    let departed = serde_json::to_vec(&state_write("written", json!({}))).unwrap();
    for (name, bytes) in [
        ("notes.txt", b"not a mirror write\n".to_vec()),
        ("0002-outcome.json", departed[..departed.len() / 2].to_vec()),
    ] {
        let mirror = tempfile::tempdir().unwrap();
        fs::write(
            mirror.path().join("0001-start.json"),
            serde_json::to_vec(&comment_written()).unwrap(),
        )
        .unwrap();
        fs::write(mirror.path().join(name), bytes).unwrap();
        let (recorder, capture) = crate::telemetry::test_recorder("rbt_fixture");
        let mut fixture = fixture_recording(
            TREE_DIGEST,
            "exited",
            "\"landed\"",
            &[("TREE_TEST_MIRROR", mirror.path().to_str().unwrap())],
            Some(recorder),
        );
        let reports = execute(&mut fixture).await;

        let Some(ExecutionReport::TreeFinished { exit, .. }) = reports.last() else {
            panic!("expected a tree finish for {name}: {reports:#?}");
        };
        assert_eq!(
            exit,
            &TreeExit {
                chosen_outcome: Some("landed".to_owned()),
                mirror: Vec::new(),
                claim_release: false,
                exports: Vec::new(),
            },
            "{name}"
        );
        let run = capture.event("runner.run");
        assert_eq!(run["um.run.result"], "succeeded", "{name}");
        assert_eq!(
            run["um.run.mirror_read_failure"], "mirror_write_invalid",
            "{name}"
        );
    }
}

/// Executes `fixture` and asserts that its run record could not be read: the attempt is
/// aborted `runner_internal_failure` with no finish, its run event naming the fault.
async fn assert_record_unreadable(
    fixture: &mut Fixture,
    capture: &crate::telemetry::TestCapture,
    case: &str,
) {
    let reports = execute(fixture).await;

    assert!(
        matches!(
            reports.last(),
            Some(ExecutionReport::Aborted { reason, .. }) if reason == "runner_internal_failure"
        ),
        "{case}: {reports:#?}"
    );
    assert!(
        !reports
            .iter()
            .any(|report| matches!(report, ExecutionReport::TreeFinished { .. })),
        "{case}"
    );
    let run = capture.event("runner.run");
    assert_eq!(
        run["um.executor_fault.reason"], "runner_internal_failure",
        "{case}"
    );
    assert_eq!(
        run["um.failure.cause_type"], "tree_run_record_unavailable",
        "{case}"
    );
}

// The record is read as the engine reads it, a regular file of bounded size. A `run.json`
// replaced by a symbolic link to a record outside the run directory is not followed: the run
// has no truthful result.
#[tokio::test]
async fn run_record_behind_a_symbolic_link_is_unreadable() {
    let (recorder, capture) = crate::telemetry::test_recorder("rbt_fixture");
    let mut fixture = fixture_recording(TREE_DIGEST, "exited", "\"planned\"", &[], Some(recorder));
    let outside = fixture.log.join("outside.json");
    let stage = fixture.log.join("stages/create");
    fs::create_dir_all(&stage).unwrap();
    std::os::unix::fs::symlink(&outside, stage.join("run.json")).unwrap();
    assert_record_unreadable(&mut fixture, &capture, "symbolic link").await;

    // `create` wrote its exited record through the link, where a following read finds it.
    let followed: Value = serde_json::from_slice(&fs::read(&outside).unwrap()).unwrap();
    assert_eq!(followed["state"], "exited");
}

// A `run.json` larger than the engine's bound on a durable record is not read whole, though it
// parses as an exited record.
#[tokio::test]
async fn run_record_larger_than_the_bound_is_unreadable() {
    let (recorder, capture) = crate::telemetry::test_recorder("rbt_fixture");
    let mut fixture = fixture_recording(TREE_DIGEST, "exited", "\"planned\"", &[], Some(recorder));
    let mut oversized =
        br#"{"state":"exited","outcome":"planned","attempts":1,"position":[]}"#.to_vec();
    let bound = usize::try_from(useful_execution::MAXIMUM_DURABLE_RECORD_BYTES).unwrap();
    oversized.resize(bound + 1, b' ');
    stage(&fixture.log, "exited", "", "run.json", &oversized);
    assert_record_unreadable(&mut fixture, &capture, "oversized").await;
}

/// A report sink that refuses a report for steps alone while `refusing` is set, keeping
/// each report it was offered beside whether it queued it.
struct StepRefusingSink {
    refusing: std::sync::atomic::AtomicBool,
    offered: Mutex<Vec<(bool, ExecutionReport)>>,
}

impl StepRefusingSink {
    fn new() -> Self {
        Self {
            refusing: std::sync::atomic::AtomicBool::new(true),
            offered: Mutex::new(Vec::new()),
        }
    }

    fn offer(&self, report: ExecutionReport) -> bool {
        let queued =
            !(report.is_steps_only() && self.refusing.load(std::sync::atomic::Ordering::SeqCst));
        self.offered.lock().unwrap().push((queued, report));
        queued
    }

    /// The reports offered so far that were queued, or that were refused.
    fn reports(&self, queued: bool) -> Vec<ExecutionReport> {
        self.offered
            .lock()
            .unwrap()
            .iter()
            .filter(|(was_queued, _)| *was_queued == queued)
            .map(|(_, report)| report.clone())
            .collect()
    }
}

// A report for steps alone that could not be queued does not end the run. Its
// observations are offered again under the same sequence with the next read, and queued
// once there is room, each once.
#[tokio::test]
async fn refused_steps_only_report_is_offered_again_and_the_run_goes_on() {
    let adopted = adopted(record("running", None, 1, json!(["build"])), None);
    let run = adopt_run(&adopted, &[], "continue").unwrap();
    let sink = StepRefusingSink::new();
    let merging = observed(json!([]), 2, "merge", "running");
    let script = async {
        // The resumed attempt is running and its root reported before its step starts.
        while !progress(&sink.reports(true))
            .iter()
            .any(|(_, attempt, ..)| *attempt == 2)
        {
            pause().await;
        }
        let state = json!({
            "attempts": [{ "attemptNumber": 2, "progress": { "steps": [step("merge", "running")] } }],
        });
        let written = adopted.log.join("state.json");
        fs::write(&written, serde_json::to_vec(&state).unwrap()).unwrap();
        fs::rename(&written, adopted.run.join("state.json")).unwrap();
        while sink.reports(false).len() < 2 {
            pause().await;
        }
        sink.refusing
            .store(false, std::sync::atomic::Ordering::SeqCst);
        while !reported_steps(&sink.reports(true)).contains(&merging) {
            pause().await;
        }
        fs::write(adopted.log.join("proceed"), b"").unwrap();
    };
    let offer = |report| sink.offer(report);
    let run_event = RunEvent::default();
    let driving = run.drive(&run_event, &offer);
    tokio::pin!(driving);
    let end = tokio::select! {
        end = &mut driving => panic!("the run ended before its step was queued: {end:#?}"),
        () = script => driving.await,
    };

    succeeded_with(&end.unwrap(), "landed");
    let queued = sink.reports(true);
    assert_eq!(
        progress(&queued)
            .iter()
            .map(|(sequence, ..)| *sequence)
            .collect::<Vec<_>>(),
        [1, 2, 3]
    );
    assert_eq!(reported_steps(&queued), std::slice::from_ref(&merging));
    for refused in step_frames(&sink.reports(false)) {
        assert_eq!(refused, (3, vec![merging.clone()]));
    }
}

// The steps flushed before a run's exit are no more owed than any other, so a run whose
// flush could not be queued still reports its result; a report that carries a new root
// position is the run's own, and one refused still ends the attempt.
#[tokio::test]
async fn refused_flush_leaves_the_result_and_a_refused_root_report_ends_the_attempt() {
    let failed = adopted_failure(&[]);
    let run = adopt_run(&failed, &[], "").unwrap();
    let sink = StepRefusingSink::new();
    let end = run
        .drive(&RunEvent::default(), &|report| sink.offer(report))
        .await
        .unwrap();
    assert!(matches!(
        end.conclusion(),
        TreeConclusion::Terminal {
            result: TransportResult::Failed { .. },
            ..
        }
    ));
    assert_eq!(
        step_frames(&sink.reports(false)),
        [(1, vec![observed(json!([]), 1, "build", "failed")])]
    );

    let running = adopted(record("running", None, 1, json!(["build"])), None);
    let run = adopt_run(&running, &[], "continue").unwrap();
    let end = run.drive(&RunEvent::default(), &|_| false).await;
    assert_eq!(end.err(), Some(super::DriveFailure::ReportUnqueued));
    assert_eq!(resumes(&running.log), 0);
}

const ADOPTED_DEFINITION: &str = "def_01k0z6r1w8f4jy2m7q9v3x5loc";
const ADOPTED_RUN: &str = "run_01k0z6r1w8f4jy2m7q9v3x5loc";

/// A run-scoped home as the assignment that created the run leaves it, and the private
/// directory of the assignment that adopts it.
struct Adopted {
    _temporary: tempfile::TempDir,
    /// The creating assignment's private directory, which holds the home.
    first: PathBuf,
    home: PathBuf,
    run: PathBuf,
    private: PathBuf,
    log: PathBuf,
    useful: PathBuf,
}

/// A home whose one run directory holds `record` as its `run.json`, and `wait` as its
/// `wait.json` when given.
fn adopted(record: Value, wait: Option<Value>) -> Adopted {
    let temporary = tempfile::tempdir().unwrap();
    let first = temporary.path().join("first/private");
    let home = super::tree_home(&first);
    let run = home
        .join("workflows")
        .join(ADOPTED_DEFINITION)
        .join("runs")
        .join(ADOPTED_RUN);
    let private = temporary.path().join("second/private");
    let log = temporary.path().join("log");
    for directory in [&run, &private, &log] {
        fs::create_dir_all(directory).unwrap();
    }
    fs::write(run.join("run.json"), serde_json::to_vec(&record).unwrap()).unwrap();
    if let Some(wait) = wait {
        fs::write(run.join("wait.json"), serde_json::to_vec(&wait).unwrap()).unwrap();
    }
    let useful = injected_useful(temporary.path());
    Adopted {
        _temporary: temporary,
        first,
        home,
        run,
        private,
        log,
        useful,
    }
}

fn record(state: &str, outcome: Option<&str>, attempts: u64, position: Value) -> Value {
    json!({ "state": state, "outcome": outcome, "attempts": attempts, "position": position })
}

/// The adopting assignment's tree run, its environment the adopting attempt's.
fn adopt_run(
    adopted: &Adopted,
    steps: &[&str],
    resumes: &str,
) -> Result<super::TreeRun, AssignmentDecline> {
    adopt_run_with(adopted, steps, resumes, "", &[])
}

/// The adopting assignment's tree run, its offer carrying the `pending` deliveries the
/// injected `useful` answers by `event`.
fn adopt_run_with(
    adopted: &Adopted,
    steps: &[&str],
    resumes: &str,
    event: &str,
    pending: &[TriggerDelivery],
) -> Result<super::TreeRun, AssignmentDecline> {
    adopt_run_at(
        adopted,
        steps,
        resumes,
        event,
        pending,
        TreeRunDependencies::new(None).with_resume_intervals(TEST_INTERVALS),
    )
}

/// `adopt_run_with`, with `dependencies` but for the injected `useful`.
fn adopt_run_at(
    adopted: &Adopted,
    steps: &[&str],
    resumes: &str,
    event: &str,
    pending: &[TriggerDelivery],
    dependencies: TreeRunDependencies,
) -> Result<super::TreeRun, AssignmentDecline> {
    let CloudFrame::AssignmentOffer {
        attempt_id,
        assignment_id,
        execution_spec,
        ..
    } = tree_offer()
    else {
        panic!("expected an assignment offer");
    };
    let environment = EnvironmentSnapshot::new([
        ("PATH", std::env::var_os("PATH").unwrap_or_default()),
        ("TREE_TEST_LOG", adopted.log.clone().into_os_string()),
        ("TREE_TEST_RESUMES", resumes.into()),
        ("TREE_TEST_EVENT", event.into()),
        ("GITHUB_TOKEN", "adopting-attempt-token".into()),
    ]);
    let steps = steps
        .iter()
        .map(|step| (*step).to_owned())
        .collect::<Vec<_>>();
    super::adopt(
        &dependencies.with_executable(adopted.useful.clone()),
        &super::TreeAdoption {
            attempt_id: &attempt_id,
            assignment_id: &assignment_id,
            home: &adopted.home,
            private: &adopted.private,
            environment: &crate::agent_login::CommandEnvironment::process(environment),
            execution_spec: &execution_spec,
            sleeper: Arc::new(crate::service::TokioSleeper),
            steps: &steps,
            pending_deliveries: pending,
        },
    )
}

/// Drives the adopted run to its end and returns the end and each progress report; an
/// adopted run given no delivery reports nothing else.
async fn drive_adopted(
    adopted: &Adopted,
    steps: &[&str],
    resumes: &str,
) -> (
    super::TreeEnd,
    Vec<(u64, useful_runner_protocol::TreeRootProgress)>,
) {
    let run = adopt_run(adopted, steps, resumes).unwrap();
    let reports = Mutex::new(Vec::new());
    let end = run
        .drive(&RunEvent::default(), &|report| {
            let ExecutionReport::TreeProgress {
                progress_sequence,
                progress,
                ..
            } = report
            else {
                panic!("an adopted run given no delivery reports only progress: {report:?}");
            };
            reports.lock().unwrap().push((progress_sequence, progress));
            true
        })
        .await
        .unwrap();
    (end, reports.into_inner().unwrap())
}

/// Every file under `root` with its contents.
fn files(root: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut files = BTreeMap::new();
    let mut pending = vec![root.to_owned()];
    while let Some(directory) = pending.pop() {
        for entry in fs::read_dir(&directory).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                pending.push(path);
            } else {
                files.insert(path.clone(), fs::read(&path).unwrap());
            }
        }
    }
    files
}

fn succeeded_with(end: &super::TreeEnd, outcome: &str) {
    let TreeConclusion::Terminal { result, exit, .. } = end.conclusion() else {
        panic!("an adopted run that exited has a result: {end:#?}");
    };
    assert_eq!(result, TransportResult::Succeeded);
    assert_eq!(exit.chosen_outcome.as_deref(), Some(outcome));
}

#[tokio::test]
async fn adopted_waiting_run_resumes_on_the_wait_without_creating_a_run() {
    let adopted = adopted(
        record("waiting", None, 2, json!(["merge"])),
        Some(json!({
            "kind": "external",
            "since": "2026-07-23T00:00:05Z",
            "step": ["merge"],
            "then": "merge",
            "rule": { "source": "github", "event": "pull_request.merged" },
            "payload": {},
        })),
    );
    fs::write(adopted.log.join("proceed"), b"").unwrap();
    let (end, reports) = drive_adopted(&adopted, &[], "held continue").await;

    assert!(!adopted.log.join("create.args").exists());
    // The wait is evaluated on entry, then again once the held interval passes.
    assert_eq!(resumes(&adopted.log), 2);
    let (sequence, first) = &reports[0];
    assert_eq!((*sequence, first.attempt), (1, 2));
    assert_eq!(
        first.wait.as_ref().map(|wait| wait.kind.as_str()),
        Some("external")
    );
    // The run ends on the attempt the wait's continuation started.
    assert_eq!(end.record.as_ref().map(|record| record.attempts), Some(3));
    succeeded_with(&end, "landed");
}

#[tokio::test]
async fn adopted_running_run_without_its_process_is_resumed_once() {
    let adopted = adopted(record("running", None, 2, json!(["build"])), None);
    fs::write(adopted.log.join("proceed"), b"").unwrap();
    let (end, reports) = drive_adopted(&adopted, &[], "continue").await;

    assert_eq!(resumes(&adopted.log), 1);
    assert_eq!(
        logged_lines(&adopted.log, "resume.args"),
        [format!(
            "workflow run resume {} --json",
            adopted.run.display()
        )]
    );
    assert_eq!(reports[0].1.attempt, 2);
    succeeded_with(&end, "landed");
}

/// The current attempt's result as the engine records it once published, before the run's
/// record reads `exited`.
fn published_result() -> Value {
    json!({ "status": "published", "relativeDirectory": "attempts/000001/result" })
}

/// The bytes of a `state.json` whose current attempt, 1, reads `state` with `result`, its
/// progress `steps`.
fn attempt_state(state: &str, result: Value, steps: Value) -> Vec<u8> {
    let state = json!({
        "schemaVersion": 1,
        "currentAttemptNumber": 1,
        "attempts": [{
            "attemptNumber": 1,
            "state": state,
            "result": result,
            "progress": { "steps": steps },
        }],
    });
    serde_json::to_vec(&state).unwrap()
}

/// Writes `run`'s `state.json` as `attempt_state` builds it.
fn write_attempt(run: &Path, state: &str, result: Value, steps: Value) {
    fs::write(run.join("state.json"), attempt_state(state, result, steps)).unwrap();
}

/// The failure of `build` an attempt records, and the primary issue it is reported as.
fn build_failure() -> (Value, Value) {
    let detail = json!({ "phase": "execution", "code": "command_exit", "exitCode": 2 });
    (
        json!({ "id": "build", "role": "step", "state": "failed", "detail": detail }),
        json!({ "node": { "id": "build", "role": "step" }, "state": "failed", "detail": detail }),
    )
}

/// The bytes of a published `result.json` that reads `failed` with `issue` as its primary
/// issue.
fn published_failure(issue: &Value) -> Vec<u8> {
    serde_json::to_vec(&json!({ "outcome": "failed", "primaryIssue": issue })).unwrap()
}

/// Writes `run`'s `attempts/000001/result/result.json`, the result `published_result()`
/// records, as `published_failure` builds it.
fn write_published_failure(run: &Path, issue: &Value) {
    let directory = run.join("attempts/000001/result");
    fs::create_dir_all(&directory).unwrap();
    fs::write(directory.join("result.json"), published_failure(issue)).unwrap();
}

/// `step` as the engine's attempt records it under `policy`, its `failurePolicy`.
fn with_policy(mut step: Value, policy: &str) -> Value {
    step["failurePolicy"] = json!(policy);
    step
}

#[tokio::test]
async fn adopted_exited_run_is_reported_as_it_reads_without_a_command() {
    let adopted = adopted(record("exited", Some("landed"), 1, json!([])), None);
    write_attempt(&adopted.run, "succeeded", published_result(), json!([]));
    let home = files(&adopted.home);
    let (end, _) = drive_adopted(&adopted, &[], "").await;

    assert!(!adopted.log.join("create.args").exists());
    assert_eq!(resumes(&adopted.log), 0);
    succeeded_with(&end, "landed");
    let TreeConclusion::Terminal { exit, .. } = end.conclusion() else {
        panic!("an exited record has a result");
    };
    assert_eq!(
        exit,
        TreeExit {
            chosen_outcome: Some("landed".to_owned()),
            mirror: Vec::new(),
            claim_release: false,
            exports: Vec::new(),
        }
    );
    assert_eq!(files(&adopted.home), home);
}

// An adopted run publishes its own assignment's log from the adoption, and once its loop
// locates the run, the run directory under the earlier attempt's home; both stay as they are
// once the loop has ended.
#[tokio::test]
async fn an_adopted_run_publishes_the_earlier_homes_run_directory_and_its_own_log() {
    let adopted = adopted(record("exited", Some("landed"), 1, json!([])), None);
    write_attempt(&adopted.run, "succeeded", published_result(), json!([]));
    let run = adopt_run(&adopted, &[], "").unwrap();
    let log = adopted.private.join("tree-run.log");
    assert_eq!(
        run.activity().paths(),
        RunPaths {
            directory: None,
            log: Some(log.clone()),
        }
    );

    let end = run.drive(&RunEvent::default(), &|_| true).await.unwrap();
    succeeded_with(&end, "landed");
    assert!(adopted.run.starts_with(&adopted.first));
    assert_eq!(
        run.activity().paths(),
        RunPaths {
            directory: Some(adopted.run.clone()),
            log: Some(log),
        }
    );
}

#[tokio::test]
async fn adopted_failed_record_reports_the_failure_its_attempt_recorded() {
    let adopted = adopted(record("exited", Some("failed"), 1, json!([])), None);
    let (failed_step, issue) = build_failure();
    write_attempt(
        &adopted.run,
        "workflow_failed",
        published_result(),
        json!([{ "id": "design", "role": "step", "state": "succeeded" }, failed_step]),
    );
    write_published_failure(&adopted.run, &issue);
    let (end, _) = drive_adopted(&adopted, &[], "").await;

    assert_eq!(resumes(&adopted.log), 0);
    let TreeConclusion::Terminal { result, exit, .. } = end.conclusion() else {
        panic!("an adopted failed record has a result: {end:#?}");
    };
    assert_eq!(
        result,
        TransportResult::Failed {
            primary_issue: issue,
            diagnostic: Some(json!({ "stage": "tree_run_adopted_failure" })),
        }
    );
    assert_eq!(exit.chosen_outcome.as_deref(), Some("failed"));
    assert!(!exit.claim_release);
}

// An adopted record that already reads `exited` is concluded, with no command run, by the
// result its current attempt recorded published, never by the name of the outcome it chose;
// with no such result it has none to report.
#[tokio::test]
async fn adopted_exited_record_concludes_from_its_current_attempt_result() {
    let (failed_step, issue) = build_failure();
    let blocked = adopted(record("exited", Some("blocked"), 1, json!([])), None);
    write_attempt(
        &blocked.run,
        "workflow_failed",
        published_result(),
        json!([failed_step]),
    );
    write_published_failure(&blocked.run, &issue);
    let (end, _) = drive_adopted(&blocked, &[], "").await;
    assert_eq!(resumes(&blocked.log), 0);
    let TreeConclusion::Terminal { result, exit, .. } = end.conclusion() else {
        panic!("an adopted failed attempt has a result: {end:#?}");
    };
    assert_eq!(
        result,
        TransportResult::Failed {
            primary_issue: issue,
            diagnostic: Some(json!({ "stage": "tree_run_adopted_failure" })),
        }
    );
    assert_eq!(exit.chosen_outcome.as_deref(), Some("blocked"));

    let failed = adopted(record("exited", Some("failed"), 1, json!([])), None);
    write_attempt(&failed.run, "succeeded", published_result(), json!([]));
    let (end, _) = drive_adopted(&failed, &[], "").await;
    assert_eq!(resumes(&failed.log), 0);
    succeeded_with(&end, "failed");

    let unrecorded = adopted(record("exited", Some("landed"), 1, json!([])), None);
    let unpublished = adopted(record("exited", Some("landed"), 1, json!([])), None);
    write_attempt(
        &unpublished.run,
        "succeeded",
        json!({ "status": "not_published", "reason": "publication_pending" }),
        json!([]),
    );
    for adopted in [unrecorded, unpublished] {
        let (end, _) = drive_adopted(&adopted, &[], "").await;
        assert_eq!(resumes(&adopted.log), 0);
        assert_eq!(
            end.conclusion(),
            TreeConclusion::Unreportable("tree_run_failure_unclassified")
        );
    }
}

// A failure read from the run directory reports the primary issue of the result its current
// attempt published, never a step the runner picks from the attempt's progress: not an
// advisory step that failed first, and a required step that ended `blocked` when the result
// names it. With no published issue to read, here no result directory, a result with no
// primary issue, a result directory replaced by a symbolic link that leaves the run
// directory, or a recorded result directory that names a parent directory, it has none to
// report.
#[tokio::test]
async fn recorded_failure_reports_the_primary_issue_its_attempt_published() {
    let (build_step, build_issue) = build_failure();
    let failed_with = |steps: Value| {
        let adopted = adopted(record("exited", Some("failed"), 1, json!([])), None);
        write_attempt(&adopted.run, "workflow_failed", published_result(), steps);
        adopted
    };
    let failed = |primary_issue: Value| TransportResult::Failed {
        primary_issue,
        diagnostic: Some(json!({ "stage": "tree_run_adopted_failure" })),
    };
    let lint = json!({
        "id": "lint",
        "role": "step",
        "state": "failed",
        "detail": { "phase": "execution", "code": "command_exit", "exitCode": 1 },
    });
    let advisory_first = failed_with(json!([
        with_policy(lint, "advisory"),
        with_policy(build_step.clone(), "required"),
    ]));
    write_published_failure(&advisory_first.run, &build_issue);
    assert_eq!(
        concluded_result(&advisory_first).await,
        failed(build_issue.clone())
    );

    let blocked_detail = json!({
        "code": "prerequisites_unsatisfied",
        "prerequisites": [{ "kind": "control", "node": "verify" }],
    });
    let blocked = failed_with(json!([with_policy(
        json!({ "id": "deploy", "role": "step", "state": "blocked", "detail": blocked_detail }),
        "required",
    )]));
    let blocked_issue = json!({
        "node": { "id": "deploy", "role": "step" },
        "state": "blocked",
        "detail": blocked_detail,
    });
    write_published_failure(&blocked.run, &blocked_issue);
    assert_eq!(concluded_result(&blocked).await, failed(blocked_issue));

    let failed_build = || failed_with(json!([with_policy(build_step.clone(), "required")]));
    let without_directory = failed_build();
    let without_issue = failed_build();
    let directory = without_issue.run.join("attempts/000001/result");
    fs::create_dir_all(&directory).unwrap();
    fs::write(
        directory.join("result.json"),
        serde_json::to_vec(&json!({ "outcome": "failed" })).unwrap(),
    )
    .unwrap();
    let linked = failed_build();
    let outside = linked.log.join("outside-result");
    fs::create_dir(&outside).unwrap();
    fs::write(outside.join("result.json"), published_failure(&build_issue)).unwrap();
    fs::create_dir_all(linked.run.join("attempts/000001")).unwrap();
    std::os::unix::fs::symlink(&outside, linked.run.join("attempts/000001/result")).unwrap();
    let climbing = failed_build();
    write_attempt(
        &climbing.run,
        "workflow_failed",
        json!({
            "status": "published",
            "relativeDirectory": "attempts/../attempts/000001/result",
        }),
        json!([with_policy(build_step.clone(), "required")]),
    );
    write_published_failure(&climbing.run, &build_issue);
    for (case, adopted) in [
        ("no result directory", without_directory),
        ("no primary issue", without_issue),
        ("linked result directory", linked),
        ("parent directory named", climbing),
    ] {
        let (end, _) = drive_adopted(&adopted, &[], "").await;
        assert_eq!(resumes(&adopted.log), 0);
        assert_eq!(
            end.conclusion(),
            TreeConclusion::Unreportable("tree_run_failure_unclassified"),
            "{case}"
        );
    }
}

/// The transport result of the adopted run, driven with no named step, which runs no
/// command and concludes by its exited record.
async fn concluded_result(adopted: &Adopted) -> TransportResult {
    let (end, _) = drive_adopted(adopted, &[], "").await;
    assert_eq!(resumes(&adopted.log), 0);
    let TreeConclusion::Terminal { result, .. } = end.conclusion() else {
        panic!("a published failure has a result: {end:#?}");
    };
    result
}

#[tokio::test]
async fn adopted_run_resumes_from_the_named_steps_in_the_adopting_environment() {
    let adopted = adopted(record("exited", Some("failed"), 1, json!([])), None);
    fs::write(adopted.log.join("proceed"), b"").unwrap();
    let first = files(&adopted.first);
    let (end, _) = drive_adopted(&adopted, &["build", "review"], "continue").await;

    assert_eq!(
        logged_lines(&adopted.log, "resume.args"),
        [format!(
            "workflow run retry {} --from build --from review --json",
            adopted.run.display()
        )]
    );
    let environment = logged_lines(&adopted.log, "resume.env");
    assert!(environment.contains(&format!("USEFUL_HOME={}", adopted.home.display())));
    assert!(environment.contains(&"GITHUB_TOKEN=adopting-attempt-token".to_owned()));
    succeeded_with(&end, "landed");
    // The adopting assignment keeps its own log and documents; under the adopted home only
    // the run's own `useful` processes wrote.
    for own in ["tree-run.log", "tree-run.json"] {
        assert!(adopted.private.join(own).is_file(), "{own}");
    }
    let changed = files(&adopted.first)
        .into_iter()
        .filter(|(path, bytes)| first.get(path) != Some(bytes))
        .map(|(path, _)| path)
        .collect::<Vec<_>>();
    assert!(
        changed.iter().all(|path| path.starts_with(&adopted.run)),
        "{changed:#?}"
    );
}

#[tokio::test]
async fn fresh_tree_progress_reports_the_first_step_the_engine_started() {
    const DEPENDENCY_FIRST: &[TreeFile] = &[TreeFile {
        path: "workflow.yaml",
        bytes: br#"schemaVersion: 1
name: orderedEntry
steps:
  check: {kind: cmd, dependsOn: [setup], command: {argv: [test, -f, ready]}}
  setup: {kind: cmd, command: {argv: [touch, ready]}}
"#,
        executable: false,
    }];
    let gateway = RecordGateway::new(RecordFault::None);
    let (mut fixture, _) = record_fixture_with_files(&gateway, DEPENDENCY_FIRST);
    no_source_offer(&mut fixture);
    start_record_tree(&mut fixture).await;
    let reports = finished_reports(&mut fixture.manager).await;
    assert_eq!(
        finished_payload(&reports, &fixture.offer)["outcome"]["outcome"],
        "succeeded"
    );
    let reported = progress_resume_steps(&reports)
        .into_iter()
        .filter_map(|(_, steps)| steps)
        .collect::<Vec<_>>();
    assert!(!reported.is_empty());
    assert!(
        reported.iter().all(|steps| steps == &["setup"]),
        "{reported:?}"
    );
}

// On the boot that kept the run's files the resume steps are those of the attempt after the
// adopted record's, whatever the attempts beside it record.
#[tokio::test]
async fn adopted_run_reports_the_steps_its_first_attempt_resumed_from() {
    let adopted = adopted(record("exited", Some("failed"), 1, json!([])), None);
    fs::write(adopted.log.join("proceed"), b"").unwrap();
    let effective: Vec<_> = (0..255)
        .map(|index| format!("writer{index}"))
        .chain(["build".to_owned()])
        .collect();
    let attempt = |number: u64, from: Value| {
        json!({
            "attemptNumber": number,
            "continuation": { "fromSteps": from },
            "progress": { "steps": [] },
        })
    };
    let state = json!({
        "schemaVersion": 1,
        "currentAttemptNumber": 2,
        "attempts": [attempt(1, json!(["design"])), attempt(2, json!(effective)), attempt(3, json!(["review"]))],
    });
    fs::write(
        adopted.run.join("state.json"),
        serde_json::to_vec(&state).unwrap(),
    )
    .unwrap();

    let (end, reports) = drive_adopted(&adopted, &["build"], "continue").await;

    succeeded_with(&end, "landed");
    let resumed = reports
        .iter()
        .map(|(_, progress)| (progress.attempt, progress.resumed_from.clone()))
        .collect::<Vec<_>>();
    assert!(
        resumed.iter().any(|(attempt, _)| *attempt == 2),
        "{resumed:?}"
    );
    for (attempt, from) in resumed {
        assert_eq!(from, (attempt == 2).then(|| effective.clone()));
    }
}

#[tokio::test]
async fn refused_first_resume_ends_the_attempt_failed_with_the_refusal_code() {
    let adopted = adopted(record("exited", Some("failed"), 1, json!([])), None);
    let (end, _) = drive_adopted(&adopted, &["build"], "refuse continue").await;

    assert_eq!(resumes(&adopted.log), 1);
    let TreeConclusion::Terminal {
        transitions,
        result,
        exit,
    } = end.conclusion()
    else {
        panic!("a refused first resume has a result: {end:#?}");
    };
    let TransportResult::Failed {
        primary_issue,
        diagnostic,
    } = &result
    else {
        panic!("a refused first resume fails the attempt");
    };
    assert_eq!(
        primary_issue["node"],
        json!({ "id": "build", "role": "step" })
    );
    assert_eq!(primary_issue["state"], "failed");
    assert_eq!(
        diagnostic,
        &Some(json!({
            "stage": "tree_run_continuation_refused",
            "declineCause": "continuation_nodes_unsatisfied",
        }))
    );
    assert_eq!(result.outcome()["outcome"], "failed");
    assert_eq!(transitions.last().unwrap()["to"]["state"], "failed");
    assert_eq!(exit, unreported_exit());
}

// A `create` the runtime refuses, here with its rejection of a root whose `requires.tools`
// names a missing tool, fails the attempt with the runtime's code rather than aborting it;
// an owner whose name begins with `-` reaches `create` as its value.
#[tokio::test]
async fn refused_create_ends_the_attempt_failed_with_the_refusal_code() {
    let mut fixture = fixture(TREE_DIGEST, "refused", "null");
    fixture
        .offer
        .execution_spec
        .workflow_tree
        .as_mut()
        .unwrap()
        .owner = Some("-Ada".to_owned());

    let reports = execute(&mut fixture).await;

    assert!(
        logged_lines(&fixture.log, "create.args").contains(&"--owner=-Ada".to_owned()),
        "{:?}",
        logged_lines(&fixture.log, "create.args")
    );
    assert!(
        reports
            .iter()
            .all(|report| !matches!(report, ExecutionReport::Aborted { .. })),
        "{reports:#?}"
    );
    let payload = &finished_payload(&reports, &fixture.offer);
    assert_eq!(payload["outcome"]["outcome"], "failed");
    assert_eq!(
        payload["outcome"]["primaryIssue"],
        json!({
            "node": { "id": "build", "role": "step" },
            "state": "failed",
            "detail": { "phase": "start", "code": "step_unavailable" },
        })
    );
    assert_eq!(
        payload["diagnostic"],
        json!({
            "stage": "tree_run_create_refused",
            "declineCause": "required_tool_unavailable",
        })
    );
    assert!(payload.get("chosenOutcome").is_none());
    assert_eq!(payload["mirror"], json!([]));
    assert_eq!(payload["claimRelease"], json!(false));
}

/// The payload of the `execution_finished` frame the last of `reports` encodes for `offer`,
/// encoding validating it against the closed protocol schema.
fn finished_payload(reports: &[ExecutionReport], offer: &AssignmentOffer) -> Value {
    let Some(finished) = reports.last() else {
        panic!("expected a terminal report");
    };
    let mut frame = encoded_frame(finished, offer);
    assert_eq!(frame["type"], "execution_finished");
    frame["payload"].take()
}

/// The frame `report` encodes for `offer`, encoding validating it against the closed
/// protocol schema.
fn encoded_frame(report: &ExecutionReport, offer: &AssignmentOffer) -> Value {
    serde_json::from_slice(&encoded_frame_bytes(report, offer)).unwrap()
}

/// The bytes of the frame `report` encodes for `offer`, as `encoded_frame` encodes it.
fn encoded_frame_bytes(report: &ExecutionReport, offer: &AssignmentOffer) -> Vec<u8> {
    let frame = report.runner_frame(
        useful_runner_protocol::RunnerEnvelope {
            message_id: "rmsg_01k0z6r1w8f4jy2m7q9v3x5abc".to_owned(),
            runner_id: "rnr_01k0z6r1w8f4jy2m7q9v3x5abd".to_owned(),
            boot_id: BOOT.to_owned(),
            sequence: 1,
            sent_at: "2026-07-23T00:00:00Z".to_owned(),
        },
        offer.assignment_id.clone(),
        offer.attempt_id.clone(),
        "2026-07-23T00:00:00Z",
    );
    useful_runner_protocol::encode_runner_frame(&frame)
        .unwrap_or_else(|error| panic!("{report:#?} does not encode: {error:?}"))
}

// A state record that could not be read is skipped only until it can be, its size and
// modification time unchanged or not.
#[test]
fn state_record_that_could_not_be_read_is_reported_once_it_can() {
    let temporary = tempfile::tempdir().unwrap();
    let state = temporary.path().join("state.json");
    let attempts =
        json!([{ "attemptNumber": 1, "progress": { "steps": [step("build", "running")] } }]);
    fs::write(
        &state,
        serde_json::to_vec(&json!({ "attempts": attempts })).unwrap(),
    )
    .unwrap();
    fs::set_permissions(&state, fs::Permissions::from_mode(0o000)).unwrap();
    let mut reader = super::steps::StepReader::default();
    reader.scan(temporary.path());
    fs::set_permissions(&state, fs::Permissions::from_mode(0o600)).unwrap();

    let steps = reader
        .scan(temporary.path())
        .into_iter()
        .map(|observation| (observation.step, observation.state.as_str()))
        .collect::<Vec<_>>();
    assert_eq!(steps, [("build".to_owned(), "running")]);
}

// The steps running now are the live steps of each run's newest attempt and of each
// `workflow` step's newest child run, in the order the step reader scans them; a `workflow`
// step a listed step beneath it names is left out, and past sixteen the rest are counted.
#[test]
fn the_steps_running_now_are_the_live_leaves_of_the_newest_attempts_and_child_runs() {
    let temporary = tempfile::tempdir().unwrap();
    let log = temporary.path();
    stage_state(
        log,
        "tree",
        "",
        &[
            (
                1,
                vec![step("build", "running"), step("abandoned", "running")],
            ),
            (
                2,
                vec![
                    step("build", "running"),
                    step("design", "running"),
                    step("package", "capturing_outputs"),
                    step("deploy", "starting"),
                    step("lint", "succeeded"),
                    step("merge", "pending"),
                ],
            ),
        ],
    );
    // The child run of `build` an earlier attempt left behind, with one of its own.
    stage_child_run(
        log,
        "tree",
        "children/build/000001",
        &[(1, vec![step("implement", "running")])],
    );
    stage_child_run(
        log,
        "tree",
        "children/build/000001/children/implement/000001",
        &[(1, vec![step("read", "running")])],
    );
    stage_child_run(
        log,
        "tree",
        "children/build/000002",
        &[(
            1,
            vec![
                step("implement", "running"),
                step("teardown", "cancelling"),
                step("review", "pending"),
            ],
        )],
    );
    // No step of `design`'s child run is running, so `design` itself is listed.
    stage_child_run(
        log,
        "tree",
        "children/design/000001",
        &[(1, vec![step("plan", "succeeded")])],
    );

    let observations = super::steps::StepReader::default().scan(&log.join("stages/tree"));
    let building = [("build", None, 2)];
    assert_eq!(
        super::steps::running_now(&observations),
        (
            vec![
                running_step(&[], 2, "design", LiveStepState::Running),
                running_step(&[], 2, "package", LiveStepState::CapturingOutputs),
                running_step(&[], 2, "deploy", LiveStepState::Starting),
                running_step(&building, 1, "implement", LiveStepState::Running),
                running_step(&building, 1, "teardown", LiveStepState::Cancelling),
            ],
            0
        )
    );

    let many = (1..=20)
        .map(|n| step(&format!("s{n}"), "running"))
        .collect();
    stage_state(log, "many", "", &[(1, many)]);
    let observations = super::steps::StepReader::default().scan(&log.join("stages/many"));
    assert_eq!(
        super::steps::running_now(&observations),
        (
            (1..=16)
                .map(|n| running_step(&[], 1, &format!("s{n}"), LiveStepState::Running))
                .collect(),
            4
        )
    );
}

// A step of the run can replace its records, so the read publishes a subject only when it is
// a string, a position or a wait's step only of at most sixteen step IDs and element numbers
// and a `since` only in RFC 3339; anything else is published as none or empty, the record
// still read.
#[test]
fn the_published_read_bounds_what_a_step_of_the_run_can_write() {
    let temporary = tempfile::tempdir().unwrap();
    let run = temporary.path();
    let write = |name: &str, value: Value| {
        fs::write(run.join(name), serde_json::to_vec(&value).unwrap()).unwrap();
    };
    let read = || {
        let record = super::records::read_record(run).unwrap();
        let wait = super::records::read_wait(run);
        super::records::published_read(&record, wait.as_ref(), &[])
    };
    let waiting = |position: Value, subject: Value| {
        json!({
            "state": "waiting",
            "outcome": null,
            "attempts": 1,
            "position": position,
            "subject": subject,
        })
    };
    let wait = |since: &str, step: Value| json!({ "kind": "answer", "since": since, "step": step, "rule": { "source": "um" } });

    let path = json!(["outer", 3, { "item": 2 }, "ask"]);
    write("run.json", waiting(path.clone(), json!("AUTO-751")));
    write("wait.json", wait("2026-07-23T00:00:05Z", path));
    let parts = vec![
        named("outer"),
        StepPathPart::Number(3),
        StepPathPart::Number(2),
        named("ask"),
    ];
    assert_eq!(
        read(),
        RunRead {
            position: parts.clone(),
            subject: Some("AUTO-751".to_owned()),
            wait: Some(OverviewWait {
                kind: "answer".to_owned(),
                since: Some("2026-07-23T00:00:05Z".to_owned()),
                step: parts,
            }),
            running_steps: Vec::new(),
            running_steps_omitted: 0,
        }
    );

    let sixteen = Value::Array(vec![json!("a"); 16]);
    for (position, subject, step) in [
        (json!(vec![json!("a"); 17]), json!(7), json!(["a", -1])),
        (
            json!(["a", null]),
            json!(null),
            json!(["a", { "item": 1, "x": 1 }]),
        ),
        (
            json!(["a", 1.5]),
            json!(["AUTO-751"]),
            json!([{ "other": 1 }]),
        ),
    ] {
        write("run.json", waiting(position, subject));
        write("wait.json", wait("2026-07-23 00:00:05", step));
        assert_eq!(
            read(),
            RunRead {
                position: Vec::new(),
                subject: None,
                wait: Some(OverviewWait {
                    kind: "answer".to_owned(),
                    since: None,
                    step: Vec::new(),
                }),
                running_steps: Vec::new(),
                running_steps_omitted: 0,
            }
        );
    }
    write("run.json", waiting(sixteen, json!(null)));
    assert_eq!(read().position, vec![named("a"); 16]);
}

// A `state.json` that a step replaced with a symbolic link is not followed, as the
// engine does not follow it, so the file it points at reports no step.
#[test]
fn state_record_behind_a_symbolic_link_reports_no_step() {
    let temporary = tempfile::tempdir().unwrap();
    let run = temporary.path().join("run");
    fs::create_dir(&run).unwrap();
    let outside = temporary.path().join("outside.json");
    let attempts =
        json!([{ "attemptNumber": 1, "progress": { "steps": [step("build", "running")] } }]);
    fs::write(
        &outside,
        serde_json::to_vec(&json!({ "attempts": attempts })).unwrap(),
    )
    .unwrap();
    std::os::unix::fs::symlink(&outside, run.join("state.json")).unwrap();

    let mut reader = super::steps::StepReader::default();
    assert!(reader.scan(&run).is_empty());
}

// A refused first resume returns before the loop reads the record, and the adopted run's
// steps are still reported under the new attempt before its result.
#[tokio::test]
async fn refused_first_resume_reports_the_adopted_steps_before_its_result() {
    let adopted = adopted_failure(&[]);
    // No record interval elapses while the refused command runs.
    let intervals = ResumeIntervals {
        record: Duration::from_secs(3600),
        ..TEST_INTERVALS
    };
    let run = adopt_run_at(
        &adopted,
        &["build"],
        "refuse",
        "",
        &[],
        TreeRunDependencies::new(None).with_resume_intervals(intervals),
    )
    .unwrap();
    let reports = Mutex::new(Vec::new());
    let end = run
        .drive(&RunEvent::default(), &|report| {
            reports.lock().unwrap().push(report);
            true
        })
        .await
        .unwrap();

    assert!(matches!(
        end.conclusion(),
        TreeConclusion::Terminal {
            result: TransportResult::Failed { .. },
            ..
        }
    ));
    assert_eq!(
        step_frames(&reports.into_inner().unwrap()),
        [(1, vec![observed(json!([]), 1, "build", "failed")])]
    );
}

// A first resume from named steps that is not refused and starts no engine attempt leaves
// the record as the earlier attempt wrote it; the adopting attempt is not reported as
// that record reads.
#[tokio::test]
async fn first_resume_that_starts_no_attempt_is_not_reported_as_the_adopted_record_reads() {
    let adopted = adopted(record("exited", Some("landed"), 1, json!([])), None);
    let run = adopt_run(&adopted, &["build"], "held").unwrap();
    let end = run.drive(&RunEvent::default(), &|_| true).await;

    assert_eq!(resumes(&adopted.log), 1);
    assert_eq!(
        end.err(),
        Some(super::DriveFailure::Cause("tree_run_resume_stalled"))
    );
}

/// One short wait of a test's poll for something another task or process does.
async fn pause() {
    crate::service::Sleeper::sleep(&crate::service::TokioSleeper, Duration::from_millis(5)).await;
}

/// Drives the adopted run from `build`, its first `retry --from` starting no engine attempt
/// before `reason`'s cancellation reaches it, and returns the loop's end.
async fn cancel_unstarted_resume(adopted: &Adopted, reason: CancellationReason) -> super::TreeEnd {
    let run = adopt_run(adopted, &["build"], "stall").unwrap();
    let resumed = adopted.log.join("resume.log");
    let cancel = async {
        // The line, not the file: the redirection creates the file before the line is written.
        while !fs::read_to_string(&resumed).is_ok_and(|resumed| resumed.ends_with('\n')) {
            pause().await;
        }
        assert!(run.cancellation().source().request_cancellation(reason));
    };
    let run_event = RunEvent::default();
    let (end, ()) = tokio::join!(run.drive(&run_event, &|_| true), cancel);
    end.unwrap()
}

// A cancellation that reaches an adopted run's first `retry --from` before it starts an
// engine attempt ends the adopting attempt cancelled or interrupted by its own reason. The
// record still reads as the earlier attempt left it, so its outcome, mirror writes and
// release request are not this attempt's, and the retained run is left as it was.
#[tokio::test]
async fn cancelled_first_resume_that_started_no_attempt_reports_nothing_of_the_adopted_record() {
    let departed = [comment_written(), state_write("written", json!({}))];
    let cases = [
        (
            adopted(record("exited", Some("landed"), 1, json!([])), None),
            CancellationReason::UserRequest,
            TransportResult::Cancelled {
                reason: CancellationReason::UserRequest,
            },
        ),
        (
            adopted_failure(&departed),
            CancellationReason::RunnerShutdown,
            TransportResult::Interrupted {
                reason: CancellationReason::RunnerShutdown,
            },
        ),
    ];
    for (adopted, reason, expected) in cases {
        let retained = files(&adopted.run);
        let end = cancel_unstarted_resume(&adopted, reason).await;

        assert_eq!(resumes(&adopted.log), 1, "{reason:?}");
        let TreeConclusion::Terminal { result, exit, .. } = end.conclusion() else {
            panic!("a cancelled first resume has a result: {end:#?}");
        };
        assert_eq!(result, expected);
        assert_eq!(exit, unreported_exit(), "{reason:?}");
        assert_eq!(files(&adopted.run), retained, "{reason:?}");
    }
}

/// The exit of an adopting attempt that reports nothing of the adopted record.
fn unreported_exit() -> TreeExit {
    TreeExit {
        chosen_outcome: None,
        mirror: Vec::new(),
        claim_release: false,
        exports: Vec::new(),
    }
}

// A cancellation the runner holds when it begins to drive an adopted run applies none of the
// offer's deliveries and launches no first `retry --from`. Over an `exited` record the attempt
// ends cancelled or interrupted with no command run, the record and its attempt count as the
// earlier attempt left them; a run that still stands is cancelled, or left as it stands for
// the runner's shutdown, as a run no process holds.
#[tokio::test]
async fn adopted_run_cancelled_before_its_drive_applies_no_delivery_and_resumes_nothing() {
    let departed = [comment_written(), state_write("written", json!({}))];
    let pending = [delivery("wtd_01k0z6r1w8f4jy2m7q9v3x5abt")];
    let cases: [(
        Adopted,
        CancellationReason,
        TransportResult,
        &[TriggerDelivery],
    ); 2] = [
        (
            adopted(record("exited", Some("landed"), 1, json!([])), None),
            CancellationReason::UserRequest,
            TransportResult::Cancelled {
                reason: CancellationReason::UserRequest,
            },
            &pending,
        ),
        (
            adopted_failure(&departed),
            CancellationReason::RunnerShutdown,
            TransportResult::Interrupted {
                reason: CancellationReason::RunnerShutdown,
            },
            &[],
        ),
    ];
    for (adopted, reason, expected, pending) in cases {
        let run = adopt_run_with(&adopted, &["build"], "continue", "cancel", pending).unwrap();
        // An unfixed resume would land at once.
        fs::write(adopted.log.join("proceed"), b"").unwrap();
        let retained = files(&adopted.run);
        assert!(run.cancellation().source().request_cancellation(reason));
        let reports = Mutex::new(Vec::new());
        let end = run
            .drive(&RunEvent::default(), &|report| {
                reports.lock().unwrap().push(report);
                true
            })
            .await
            .unwrap();

        assert_eq!(resumes(&adopted.log), 0, "{reason:?}");
        assert!(!adopted.log.join("cancel.args").exists(), "{reason:?}");
        assert!(!adopted.log.join("event.args").exists(), "{reason:?}");
        assert_eq!(order(&adopted.log), Vec::<String>::new(), "{reason:?}");
        assert_eq!(applications(&reports.into_inner().unwrap()), []);
        let TreeConclusion::Terminal { result, exit, .. } = end.conclusion() else {
            panic!("a cancelled adopted run has a result: {end:#?}");
        };
        assert_eq!(result, expected);
        assert_eq!(exit, unreported_exit(), "{reason:?}");
        assert_eq!(files(&adopted.run), retained, "{reason:?}");
    }

    let waiting = adopted_merge_stop();
    let run = adopt_run(&waiting, &["merge"], "continue").unwrap();
    fs::write(waiting.log.join("proceed"), b"").unwrap();
    assert!(
        run.cancellation()
            .source()
            .request_cancellation(CancellationReason::UserRequest)
    );
    let end = run.drive(&RunEvent::default(), &|_| true).await.unwrap();

    assert_eq!(resumes(&waiting.log), 0);
    cancel_arguments(&waiting.log);
    let TreeConclusion::Terminal { result, exit, .. } = end.conclusion() else {
        panic!("a cancelled standing adopted run has a result: {end:#?}");
    };
    assert_eq!(result.outcome()["outcome"], "cancelled");
    assert_eq!(exit.chosen_outcome.as_deref(), Some("canceled"));

    // The runner's shutdown cancels nothing: the standing run is left as it stands.
    let left = adopted_merge_stop();
    let run = adopt_run(&left, &["merge"], "continue").unwrap();
    fs::write(left.log.join("proceed"), b"").unwrap();
    let retained = files(&left.run);
    assert!(
        run.cancellation()
            .source()
            .request_cancellation(CancellationReason::RunnerShutdown)
    );
    let end = run.drive(&RunEvent::default(), &|_| true).await.unwrap();

    assert_eq!(resumes(&left.log), 0);
    assert!(!left.log.join("cancel.args").exists());
    let TreeConclusion::Terminal { result, exit, .. } = end.conclusion() else {
        panic!("an interrupted standing adopted run has a result: {end:#?}");
    };
    assert_eq!(
        result,
        TransportResult::Interrupted {
            reason: CancellationReason::RunnerShutdown,
        }
    );
    assert_eq!(exit, unreported_exit());
    assert_eq!(files(&left.run), retained);
}

// A cancellation that arrives while the offer's pending delivery is being applied abandons it,
// reported as nothing, and launches no first `retry --from`; the adopted `exited` record is
// left as the earlier attempt left it.
#[tokio::test]
async fn adopted_run_cancelled_while_a_pending_delivery_is_applied_resumes_nothing() {
    let adopted = adopted_failure(&[]);
    fs::write(adopted.log.join("proceed"), b"").unwrap();
    let run = adopt_run_with(
        &adopted,
        &["build"],
        "continue",
        "hang",
        &[delivery("wtd_01k0z6r1w8f4jy2m7q9v3x5abt")],
    )
    .unwrap();
    let retained = files(&adopted.run);
    let reports = Mutex::new(Vec::new());
    let report = |report| {
        reports.lock().unwrap().push(report);
        true
    };
    let cancel = async {
        let hang = hanging_event(&adopted.log).await;
        assert!(
            run.cancellation()
                .source()
                .request_cancellation(CancellationReason::UserRequest)
        );
        hang
    };
    let (end, hang) = crate::service::test_support::with_watchdog(async {
        let run_event = RunEvent::default();
        tokio::join!(run.drive(&run_event, &report), cancel)
    })
    .await
    .expect("the hanging event was not abandoned");
    let end = end.unwrap();

    assert!(
        ended(hang).await,
        "the event's process group was not killed"
    );
    assert_eq!(order(&adopted.log), ["event"]);
    assert_eq!(resumes(&adopted.log), 0);
    assert!(!adopted.log.join("cancel.args").exists());
    assert_eq!(applications(&reports.into_inner().unwrap()), []);
    let TreeConclusion::Terminal { result, exit, .. } = end.conclusion() else {
        panic!("a cancelled adopted run has a result: {end:#?}");
    };
    assert_eq!(
        result,
        TransportResult::Cancelled {
            reason: CancellationReason::UserRequest,
        }
    );
    assert_eq!(exit, unreported_exit());
    assert_eq!(files(&adopted.run), retained);
}

/// A home whose one run waits at `merge` on a stop only a control resolves.
fn adopted_merge_stop() -> Adopted {
    adopted(
        record("waiting", None, 1, json!(["merge"])),
        Some(json!({
            "kind": "stop",
            "since": "2026-07-23T00:00:05Z",
            "step": ["merge"],
            "then": "merge",
            "rule": { "source": "um", "event": "pull_request.merged" },
            "payload": {},
        })),
    )
}

/// A home whose one run reads `exited` `failed`, its current attempt recording `build`
/// failed and its result published with `build`'s failure as its primary issue, beside
/// `writes` as its `mirror/` files.
fn adopted_failure(writes: &[Value]) -> Adopted {
    let adopted = adopted(record("exited", Some("failed"), 1, json!([])), None);
    write_attempt(
        &adopted.run,
        "workflow_failed",
        published_result(),
        json!([build_failure().0]),
    );
    write_published_failure(&adopted.run, &build_failure().1);
    let mirror = adopted.run.join("mirror");
    fs::create_dir(&mirror).unwrap();
    for (index, write) in writes.iter().enumerate() {
        fs::write(
            mirror.join(format!(
                "{:04}-{}.json",
                index + 1,
                write["hook"].as_str().unwrap()
            )),
            serde_json::to_vec(write).unwrap(),
        )
        .unwrap();
    }
    adopted
}

// An adopted run's exit, the one concluded from a record that already read `exited` included,
// reports every attempt's mirror writes but requests release only on a departure its own
// write confirmed, so a record it adopted already `exited` requests none; a refused first
// resume changed nothing and requests none.
#[tokio::test]
async fn adopted_exit_reports_the_run_mirror_and_releases_only_on_its_own_departure() {
    let writes = [comment_written(), state_write("written", json!({}))];
    let recorded = adopted_failure(&writes);
    let (end, _) = drive_adopted(&recorded, &[], "").await;
    let TreeConclusion::Terminal { exit, .. } = end.conclusion() else {
        panic!("an adopted failed record has a result: {end:#?}");
    };
    assert_eq!(
        exit,
        TreeExit {
            chosen_outcome: Some("failed".to_owned()),
            mirror: writes.iter().cloned().map(mirror_result).collect(),
            claim_release: false,
            exports: Vec::new(),
        }
    );

    let refused = adopted_failure(&writes);
    let (end, _) = drive_adopted(&refused, &["build"], "refuse").await;
    let TreeConclusion::Terminal { exit, .. } = end.conclusion() else {
        panic!("a refused first resume has a result: {end:#?}");
    };
    assert_eq!(exit, unreported_exit());
}

/// Stages `write` as the mirror file `name` the injected `useful` copies into the run's `mirror/`
/// at stage `stage`.
fn stage_mirror_write(log: &Path, stage: &str, name: &str, write: &Value) {
    let mirror = log.join("stages").join(stage).join("mirror");
    fs::create_dir_all(&mirror).unwrap();
    fs::write(mirror.join(name), serde_json::to_vec(write).unwrap()).unwrap();
}

// A continuation requests release only on a departure its own outcome write confirmed: not
// when that write failed or it made none, whatever the earlier attempt's write confirmed,
// and every attempt's writes are reported.
#[tokio::test]
async fn adopted_continuation_requests_release_only_on_its_own_outcome_write() {
    let earlier = [comment_written(), state_write("written", json!({}))];
    let failed = state_write(
        "failed",
        json!({"code": "mirror_write_rejected", "diagnostic": "The update was not confirmed."}),
    );
    for (own, release) in [
        (Some(failed), false),
        (None, false),
        (Some(state_write("written", json!({}))), true),
    ] {
        let continued = adopted_failure(&earlier);
        fs::write(continued.log.join("proceed"), b"").unwrap();
        if let Some(own) = &own {
            stage_mirror_write(&continued.log, "landed", "0003-outcome.json", own);
        }
        let (end, _) = drive_adopted(&continued, &["build"], "continue").await;
        let TreeConclusion::Terminal { exit, .. } = end.conclusion() else {
            panic!("a continued adopted run has a result: {end:#?}");
        };
        assert_eq!(
            exit,
            TreeExit {
                chosen_outcome: Some("landed".to_owned()),
                mirror: earlier
                    .iter()
                    .chain(&own)
                    .cloned()
                    .map(mirror_result)
                    .collect(),
                claim_release: release,
                exports: Vec::new(),
            },
            "{own:#?}"
        );
    }
}

// A `mirror/` the runner cannot read when it adopts the run leaves every write the exit
// finds an earlier attempt's, so the continuation reports them, requests no release even
// on a `written` outcome write, and keeps the read failure's class for the run event.
#[tokio::test]
async fn adopted_run_whose_earlier_writes_cannot_be_counted_requests_no_release() {
    let written = state_write("written", json!({}));
    let bytes = serde_json::to_vec(&written).unwrap();
    let continued = adopted_failure(&[]);
    // Unreadable at adoption: a truncated write, which the stage `landed` replaces.
    fs::write(
        continued.run.join("mirror/0001-outcome.json"),
        &bytes[..bytes.len() / 2],
    )
    .unwrap();
    fs::write(continued.log.join("proceed"), b"").unwrap();
    for name in ["0001-outcome.json", "0002-outcome.json"] {
        stage_mirror_write(&continued.log, "landed", name, &written);
    }
    let (end, _) = drive_adopted(&continued, &["build"], "continue").await;
    assert_eq!(end.mirror_failure, Some("mirror_write_invalid"));
    let TreeConclusion::Terminal { exit, .. } = end.conclusion() else {
        panic!("a continued adopted run has a result: {end:#?}");
    };
    assert_eq!(
        exit,
        TreeExit {
            chosen_outcome: Some("landed".to_owned()),
            mirror: vec![mirror_result(written.clone()), mirror_result(written)],
            claim_release: false,
            exports: Vec::new(),
        }
    );
}

/// Drives the adopted run its offer carrying `pending` to its end and returns the end and
/// each report.
async fn drive_adopted_with(
    adopted: &Adopted,
    steps: &[&str],
    event: &str,
    pending: &[TriggerDelivery],
) -> (super::TreeEnd, Vec<ExecutionReport>) {
    let run = adopt_run_with(adopted, steps, "continue", event, pending).unwrap();
    let reports = Mutex::new(Vec::new());
    let end = run
        .drive(&RunEvent::default(), &|report| {
            reports.lock().unwrap().push(report);
            true
        })
        .await
        .unwrap();
    (end, reports.into_inner().unwrap())
}

// The deliveries a continuation offer carries are applied to the adopted run before its
// first command; one that ends the standing run leaves its named steps unresumed, and a
// refused one lets the run resume from them.
#[tokio::test]
async fn adopted_run_applies_its_offer_pending_deliveries_before_its_first_command() {
    let waiting = adopted_merge_stop();
    let (end, reports) = drive_adopted_with(
        &waiting,
        &["merge"],
        "cancel",
        &[delivery("wtd_01k0z6r1w8f4jy2m7q9v3x5abt")],
    )
    .await;
    assert_eq!(order(&waiting.log), ["event"]);
    assert_eq!(
        applications(&reports),
        [TriggerDeliveryApplication {
            delivery_id: "wtd_01k0z6r1w8f4jy2m7q9v3x5abt".to_owned(),
            outcome: TriggerDeliveryOutcome::Applied(TriggerDeliveryAction::Cancel),
            observation: canceled_observation(),
        }]
    );
    let TreeConclusion::Terminal { result, exit, .. } = end.conclusion() else {
        panic!("a cancelled adopted run has a result: {end:#?}");
    };
    assert_eq!(result.outcome()["outcome"], "cancelled");
    assert_eq!(exit.chosen_outcome.as_deref(), Some("canceled"));

    let failed = adopted_failure(&[]);
    fs::write(failed.log.join("proceed"), b"").unwrap();
    let (end, reports) = drive_adopted_with(
        &failed,
        &["build"],
        "owned",
        &[delivery("wtd_01k0z6r1w8f4jy2m7q9v3x5abx")],
    )
    .await;
    assert_eq!(order(&failed.log), ["event", "resume"]);
    assert_eq!(
        applications(&reports)
            .iter()
            .map(|application| &application.outcome)
            .collect::<Vec<_>>(),
        [&TriggerDeliveryOutcome::Refused {
            code: "issue_in_owned_state".to_owned(),
        }]
    );
    succeeded_with(&end, "landed");
}

// The writes an adopted run's `mirror/` held are counted before the offer's deliveries are
// applied, so a delivery that ends the run requests release only on an outcome write its
// application made.
#[tokio::test]
async fn adopted_run_counts_its_earlier_writes_before_applying_its_offer_deliveries() {
    let earlier = state_write("written", json!({}));
    for (own, release) in [
        (Some(state_write("written", json!({}))), true),
        (None, false),
    ] {
        let waiting = adopted(
            record("waiting", None, 1, json!(["merge"])),
            Some(json!({
                "kind": "stop",
                "since": "2026-07-23T00:00:05Z",
                "step": ["merge"],
                "then": "merge",
                "rule": { "source": "um", "event": "pull_request.merged" },
                "payload": {},
            })),
        );
        let mirror = waiting.run.join("mirror");
        fs::create_dir(&mirror).unwrap();
        fs::write(
            mirror.join("0001-outcome.json"),
            serde_json::to_vec(&earlier).unwrap(),
        )
        .unwrap();
        if let Some(own) = &own {
            stage_mirror_write(&waiting.log, "event", "0002-outcome.json", own);
        }
        let (end, _) = drive_adopted_with(
            &waiting,
            &["merge"],
            "cancel",
            &[delivery("wtd_01k0z6r1w8f4jy2m7q9v3x5abt")],
        )
        .await;
        assert_eq!(order(&waiting.log), ["event"]);
        let TreeConclusion::Terminal { exit, .. } = end.conclusion() else {
            panic!("a cancelled adopted run has a result: {end:#?}");
        };
        assert_eq!(
            exit,
            TreeExit {
                chosen_outcome: Some("canceled".to_owned()),
                mirror: std::iter::once(&earlier)
                    .chain(&own)
                    .cloned()
                    .map(mirror_result)
                    .collect(),
                claim_release: release,
                exports: Vec::new(),
            },
            "{own:#?}"
        );
    }
}

#[test]
fn home_without_exactly_one_run_refuses_adoption() {
    let unavailable = AssignmentDecline::RunnerUnable(
        useful_runner_protocol::RunnerUnableReason::RetainedWorkspaceUnavailable,
    )
    .diagnosed("workflow_tree_adoption", "tree_run_directory_unavailable");

    let none = adopted(record("exited", Some("landed"), 1, json!([])), None);
    fs::remove_dir_all(&none.run).unwrap();
    assert_eq!(adopt_run(&none, &[], "").err(), Some(unavailable.clone()));

    let two = adopted(record("exited", Some("landed"), 1, json!([])), None);
    fs::create_dir(two.run.with_file_name("run_01k0z6r1w8f4jy2m7q9v3x5lod")).unwrap();
    assert_eq!(adopt_run(&two, &[], "").err(), Some(unavailable.clone()));

    let homeless = adopted(record("exited", Some("landed"), 1, json!([])), None);
    fs::remove_dir_all(&homeless.home).unwrap();
    assert_eq!(adopt_run(&homeless, &[], "").err(), Some(unavailable));
}

/// The boot of the tree run manager's work root.
const BOOT: &str = "rbt_01k0z6r1w8f4jy2m7q9v3x5abe";

/// The result the injected `useful` reports for a run failing in `build`.
const BUILD_FAILED: &str = r#"{"outcome":"failed","primaryIssue":{"node":{"id":"build","role":"step"},"state":"failed","detail":{"phase":"execution","code":"command_exit","exitCode":2}}}"#;

/// A manager whose first attempt's run fails in `build` and is left retained, with
/// `variables` added to the daemon's environment.
fn failed_fixture(variables: &[(&str, &str)]) -> Fixture {
    let variables = [("TREE_TEST_RESULT", BUILD_FAILED)]
        .into_iter()
        .chain(variables.iter().copied())
        .collect::<Vec<_>>();
    fixture_with(TREE_DIGEST, "exited", "\"failed\"", &variables)
}

/// The continuation of `prior` as its next attempt on boot `boot`, from `steps`, of the
/// retained workspace `execution_root`, its ids ending in `suffix`.
fn continuation_of(
    prior: &AssignmentOffer,
    boot: &str,
    execution_root: &Path,
    steps: &[&str],
    suffix: &str,
) -> AssignmentOffer {
    let mut next = next_attempt(prior, suffix);
    let definition_source = prior
        .execution_spec
        .source
        .as_ref()
        .map(|source| source.workflow_definition_source.clone());
    next.continuation = Some(Box::new(ContinuationOffer {
        prior_assignment_id: prior.assignment_id.clone(),
        prior_attempt_id: prior.attempt_id.clone(),
        required_runner_boot_id: boot.to_owned(),
        execution_root: execution_root.to_str().unwrap().to_owned(),
        definition_source,
        effective_capacity: prior.execution_spec.capacity.clone(),
        prior_manifest_digest: prior.execution_spec.capacity.source_closure_digest.clone(),
        request: json!({ "fromSteps": steps, "definition": "inherited" }),
        reexecuted_steps: steps.iter().map(|step| (*step).to_owned()).collect(),
        inherited_steps: Vec::new(),
        prior_settlement_snapshot: None,
    }));
    next
}

fn next_attempt(prior: &AssignmentOffer, suffix: &str) -> AssignmentOffer {
    let mut next = prior.clone();
    next.effect_id = format!("eff_01k0z6r1w8f4jy2m7q9v3x5{suffix}");
    next.assignment_id = format!("asn_01k0z6r1w8f4jy2m7q9v3x5{suffix}");
    next.attempt_id = format!("atm_01k0z6r1w8f4jy2m7q9v3x5{suffix}");
    next.execution_spec.execution_spec_id = format!("xsp_01k0z6r1w8f4jy2m7q9v3x5{suffix}");
    next.attempt_number = prior.attempt_number + 1;
    next.continuation = None;
    next.handover = None;
    next
}

fn handover_of(prior: &AssignmentOffer, steps: &[&str], suffix: &str) -> AssignmentOffer {
    let mut next = next_attempt(prior, suffix);
    next.handover = Some(Box::new(useful_runner_protocol::HandoverOffer {
        prior_attempt_id: prior.attempt_id.clone(),
        definition_source: prior
            .execution_spec
            .source
            .as_ref()
            .map(|s| s.workflow_definition_source.clone()),
        effective_capacity: prior.execution_spec.capacity.clone(),
        prior_manifest_digest: prior.execution_spec.capacity.source_closure_digest.clone(),
        request: json!({"fromSteps": steps, "definition": "inherited", "runner": "replacement"}),
        reexecuted_steps: steps.iter().map(|s| (*s).to_owned()).collect(),
    }));
    next
}

/// What a `workspace_retention_report` names: assignment, attempt and execution root.
fn retention_reports(observations: &[AssignmentObservation]) -> Vec<(String, String, String)> {
    observations
        .iter()
        .filter_map(|observation| match observation {
            AssignmentObservation::WorkspaceRetention {
                assignment_id,
                attempt_id,
                execution_root,
                state,
                ..
            } => {
                assert_eq!(state, "retained");
                Some((
                    assignment_id.clone(),
                    attempt_id.clone(),
                    execution_root.clone(),
                ))
            }
            _ => None,
        })
        .collect()
}

/// Acknowledges every queued retention report, as Cloud does once it records one.
fn acknowledge_retention(manager: &mut AssignmentManager) {
    for pending in manager.pending_observations(&std::collections::BTreeSet::new(), 100) {
        if matches!(
            pending.observation,
            AssignmentObservation::WorkspaceRetention { .. }
        ) {
            manager.acknowledge_observation(pending.id);
        }
    }
}

#[tokio::test]
async fn a_succeeded_tree_run_reports_and_keeps_its_workspace_and_home() {
    let mut fixture = fixture(TREE_DIGEST, "exited", "\"landed\"");
    let reports = execute(&mut fixture).await;
    let settled = settled_observations(&mut fixture.manager).await;

    assert!(
        matches!(reports.last(), Some(ExecutionReport::TreeFinished { outcome, .. })
            if outcome["outcome"] == "succeeded"),
        "{reports:#?}"
    );
    let assignment = fs::canonicalize(fixture._temporary.path())
        .unwrap()
        .join("work")
        .join(BOOT)
        .join(&fixture.offer.assignment_id);
    let workspace = assignment.join("workspace");
    assert_eq!(
        retention_reports(&settled),
        [(
            fixture.offer.assignment_id.clone(),
            fixture.offer.attempt_id.clone(),
            workspace.to_str().unwrap().to_owned(),
        )]
    );
    assert!(workspace.is_dir());
    assert!(assignment.join("private/home").is_dir());
    let record = fs::read_to_string(assignment.join(".useful-runner-serve-attempt-v1")).unwrap();
    assert!(record.lines().any(|line| line == "disposition=succeeded"));
    assert!(!cleanup_failed(&mut fixture.manager));
}

/// Runs the fixture's first attempt to its terminal report, acknowledges it and its
/// retention report, and returns the workspace the report names.
async fn retained_first_attempt(fixture: &mut Fixture) -> PathBuf {
    let reports = execute(fixture).await;
    assert!(
        matches!(reports.last(), Some(ExecutionReport::TreeFinished { outcome, .. })
            if outcome["outcome"] == "failed"),
        "{reports:#?}"
    );
    let retained = retention_reports(&settled_observations(&mut fixture.manager).await);
    let [(assignment, attempt, root)] = retained.as_slice() else {
        panic!("one retention report: {retained:#?}");
    };
    assert_eq!(
        (assignment, attempt),
        (&fixture.offer.assignment_id, &fixture.offer.attempt_id)
    );
    let root = PathBuf::from(root);
    acknowledge_retention(&mut fixture.manager);
    root
}

/// Prepares, starts and runs the continuation `offer` to its acknowledged terminal
/// report, its effects ending in `suffix`.
async fn execute_continued(fixture: &mut Fixture, offer: &AssignmentOffer) -> Vec<ExecutionReport> {
    let suffix = &offer.assignment_id[offer.assignment_id.len() - 3..];
    let (decline, ready) = prepare_continued(
        &mut fixture.manager,
        offer,
        &format!("eff_01k0z6r1w8f4jy2m7q9v3x5p{}", &suffix[1..]),
    )
    .await;
    assert_eq!(decline, None);
    assert!(
        ready,
        "the runner sends continuation_ready before it accepts"
    );
    start_offered_with(
        &mut fixture.manager,
        offer,
        [
            &format!("eff_01k0z6r1w8f4jy2m7q9v3x5s{}", &suffix[1..]),
            &format!("eff_01k0z6r1w8f4jy2m7q9v3x5t{}", &suffix[1..]),
        ],
    )
    .spawn();
    finished_reports(&mut fixture.manager).await
}

/// The directory of `assignment` under the manager's work root on `BOOT`.
fn assignment_directory(workspace: &Path, assignment: &str) -> PathBuf {
    workspace.parent().unwrap().with_file_name(assignment)
}

/// The run directory the first attempt created under its home.
fn created_run(workspace: &Path, first: &AssignmentOffer) -> PathBuf {
    assignment_directory(workspace, &first.assignment_id)
        .join("private/home/workflows")
        .join(ADOPTED_DEFINITION)
        .join("runs")
        .join(ADOPTED_RUN)
}

// The manager logs a `run_continued` with the run and assignment of an offer it accepts
// as a continuation, and none for a first attempt.
#[tokio::test]
async fn an_accepted_continuation_logs_run_continued_and_a_first_attempt_none() {
    let mut fixture = failed_fixture(&[]);
    let workspace = retained_first_attempt(&mut fixture).await;
    assert_eq!(logged_runs(&fixture.manager), []);
    let first = fixture.offer.clone();
    fs::remove_dir_all(&fixture.source).unwrap();
    fs::write(fixture.log.join("answer"), "continue").unwrap();
    fs::write(fixture.log.join("proceed"), b"").unwrap();
    let next = continuation_of(&first, BOOT, &workspace, &["build"], "cn1");

    execute_continued(&mut fixture, &next).await;

    assert_eq!(
        logged_runs(&fixture.manager),
        [(
            OpenWord::Known(RunnerEventKind::RunContinued),
            1,
            Some(next.run_id.clone()),
            Some(next.assignment_id.clone()),
        )]
    );
}

#[tokio::test]
async fn continuation_offer_adopts_the_retained_run_and_resumes_it_from_the_named_steps() {
    let mut fixture = failed_fixture(&[]);
    let workspace = retained_first_attempt(&mut fixture).await;
    let first = fixture.offer.clone();
    let run = created_run(&workspace, &first);
    fs::remove_file(fixture.log.join("create.args")).unwrap();
    // A checkout would clone this repository; adoption needs none.
    fs::remove_dir_all(&fixture.source).unwrap();
    fs::write(fixture.log.join("answer"), "continue").unwrap();
    fs::write(fixture.log.join("proceed"), b"").unwrap();
    let next = continuation_of(&first, BOOT, &workspace, &["build"], "cn1");

    let reports = execute_continued(&mut fixture, &next).await;

    assert_eq!(fixture.capability_requests.lock().unwrap().len(), 1);
    assert!(!fixture.log.join("create.args").exists());
    assert_eq!(
        logged_lines(&fixture.log, "resume.args"),
        [format!(
            "workflow run retry {} --from build --json",
            run.display()
        )]
    );
    let home = assignment_directory(&workspace, &first.assignment_id).join("private/home");
    assert!(
        logged_lines(&fixture.log, "resume.env")
            .contains(&format!("USEFUL_HOME={}", home.display()))
    );
    assert!(
        !assignment_directory(&workspace, &next.assignment_id)
            .join("workspace")
            .exists(),
        "the continuation executes in the retained workspace, not a new one"
    );
    assert!(
        reports
            .iter()
            .all(|report| !matches!(report, ExecutionReport::Aborted { .. }))
    );
    let Some(ExecutionReport::TreeFinished { outcome, exit, .. }) = reports.last() else {
        panic!("expected a tree finish: {reports:#?}");
    };
    assert_eq!(outcome["outcome"], "succeeded");
    assert_eq!(exit.chosen_outcome.as_deref(), Some("landed"));

    // A succeeded continuation keeps its own directory and the workspace it adopted.
    let settled = settled_observations(&mut fixture.manager).await;
    assert_eq!(
        retention_reports(&settled),
        [(
            next.assignment_id.clone(),
            next.attempt_id.clone(),
            workspace.to_str().unwrap().to_owned(),
        )]
    );
    assert!(!cleanup_failed(&mut fixture.manager));
    assert!(workspace.is_dir());
    assert!(assignment_directory(&workspace, &next.assignment_id).is_dir());
}

// A continuation that adopts a tree run on a GitHub project resumes it with the runner's Git
// read relay in the retained workspace, for the origin the first attempt cloned however many
// remotes a step added there, and leaves no wiring in the workspace it retains.
#[tokio::test]
async fn continuation_of_a_github_tree_run_resumes_it_over_the_relay_for_the_first_origin() {
    let (mut fixture, github, marker) = github_tree_fixture();
    let workspace = retained_first_attempt(&mut fixture).await;
    let first = fixture.offer.clone();
    run_fixture_git(
        &workspace,
        &[
            "remote",
            "add",
            "upstream",
            "https://upstream.invalid/repository.git",
        ],
    );
    fs::write(fixture.log.join("answer"), "refuse").unwrap();
    let next = continuation_of(&first, BOOT, &workspace, &["build"], "cn1");

    let reports = execute_continued(&mut fixture, &next).await;

    assert_eq!(
        logged_lines(&fixture.log, "resume.args"),
        [format!(
            "workflow run retry {} --from build --json",
            created_run(&workspace, &first).display()
        )]
    );
    assert_eq!(
        finished_payload(&reports, &next)["outcome"]["outcome"],
        "failed"
    );
    assert_relay_observed(&fixture.log, "resume", &github, &marker);
    assert_eq!(github.issued_workflow_git.load(Ordering::SeqCst), 2);
    assert_eq!(
        retention_reports(&settled_observations(&mut fixture.manager).await),
        [(
            next.assignment_id.clone(),
            next.attempt_id.clone(),
            workspace.to_str().unwrap().to_owned(),
        )]
    );
    assert_no_runner_git_wiring(
        &workspace,
        &assignment_directory(&workspace, &next.assignment_id).join("private"),
    );
}

// A run whose first attempt recorded no origin, as one an earlier release created, is
// adopted and resumed with no relay and no credential issued.
#[tokio::test]
async fn continuation_of_a_tree_run_without_an_origin_record_resumes_it_without_the_relay() {
    let (mut fixture, github, _) = github_tree_fixture();
    let workspace = retained_first_attempt(&mut fixture).await;
    let first = fixture.offer.clone();
    fs::remove_file(
        super::TreeLayout::under(
            &assignment_directory(&workspace, &first.assignment_id).join("private"),
        )
        .origin,
    )
    .unwrap();
    fs::write(fixture.log.join("answer"), "continue").unwrap();
    fs::write(fixture.log.join("proceed"), b"").unwrap();
    let next = continuation_of(&first, BOOT, &workspace, &["build"], "cn1");

    let reports = execute_continued(&mut fixture, &next).await;

    assert_eq!(
        logged_lines(&fixture.log, "resume.args"),
        [format!(
            "workflow run retry {} --from build --json",
            created_run(&workspace, &first).display()
        )]
    );
    assert_eq!(chosen_outcome(&reports).as_deref(), Some("landed"));
    assert_eq!(
        fs::read_to_string(fixture.log.join("resume.git-config")).unwrap(),
        ""
    );
    assert_eq!(github.issued_workflow_git.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn continuation_of_a_tree_run_with_no_source_resumes_it_in_the_retained_workspace() {
    let (mut fixture, broker) = gitlab_tree_fixture();
    no_source_offer(&mut fixture);
    let workspace = retained_first_attempt(&mut fixture).await;
    assert!(fs::read_dir(&workspace).unwrap().next().is_none());
    assert!(
        !assignment_directory(&workspace, &fixture.offer.assignment_id)
            .join("private/tree-origin")
            .exists()
    );
    let next = continuation_of(&fixture.offer, BOOT, &workspace, &["build"], "cn1");
    assert!(
        next.continuation
            .as_ref()
            .unwrap()
            .definition_source
            .is_none()
    );
    fs::write(fixture.log.join("answer"), "continue").unwrap();
    fs::write(fixture.log.join("proceed"), b"").unwrap();

    let reports = execute_continued(&mut fixture, &next).await;

    assert_eq!(chosen_outcome(&reports).as_deref(), Some("landed"));
    assert_eq!(
        logged_lines(&fixture.log, "resume.args"),
        [format!(
            "workflow run retry {} --from build --json",
            created_run(&workspace, &fixture.offer).display()
        )]
    );
    assert_eq!(broker.issued_preparation(), 0);
    assert_eq!(broker.issued_workflow_git(), 0);
}

#[tokio::test]
async fn continuation_offer_for_another_boot_is_declined_as_any_continuation() {
    let mut fixture = failed_fixture(&[]);
    let workspace = retained_first_attempt(&mut fixture).await;
    let next = continuation_of(
        &fixture.offer,
        "rbt_01k0z6r1w8f4jy2m7q9v3x5zzz",
        &workspace,
        &["build"],
        "cn1",
    );

    let (decline, ready) = prepare_continued(
        &mut fixture.manager,
        &next,
        "eff_01k0z6r1w8f4jy2m7q9v3x5pn1",
    )
    .await;

    assert_eq!(
        decline,
        Some(AssignmentDecline::RunnerUnable(
            RunnerUnableReason::ExecutionEnvironmentUnavailable
        ))
    );
    assert!(!ready);
    assert!(!fixture.log.join("resume.args").exists());
}

#[tokio::test]
async fn retained_chain_without_a_tree_home_is_declined_retained_workspace_unavailable() {
    let mut fixture = failed_fixture(&[]);
    let workspace = retained_first_attempt(&mut fixture).await;
    fs::remove_dir_all(
        assignment_directory(&workspace, &fixture.offer.assignment_id).join("private/home"),
    )
    .unwrap();
    let next = continuation_of(&fixture.offer, BOOT, &workspace, &["build"], "cn1");

    let (decline, _) = prepare_continued(
        &mut fixture.manager,
        &next,
        "eff_01k0z6r1w8f4jy2m7q9v3x5pn1",
    )
    .await;

    assert_eq!(
        decline,
        Some(
            AssignmentDecline::RunnerUnable(RunnerUnableReason::RetainedWorkspaceUnavailable)
                .diagnosed("workflow_tree_adoption", "tree_run_home_unavailable")
        )
    );
    assert!(!fixture.log.join("resume.args").exists());
}

#[tokio::test]
async fn continuation_of_a_removed_assignment_directory_is_declined_retained_workspace_unavailable()
{
    let mut fixture = failed_fixture(&[]);
    let workspace = retained_first_attempt(&mut fixture).await;
    fs::remove_dir_all(assignment_directory(
        &workspace,
        &fixture.offer.assignment_id,
    ))
    .unwrap();
    let next = continuation_of(&fixture.offer, BOOT, &workspace, &["build"], "cn1");

    let (decline, _) = prepare_continued(
        &mut fixture.manager,
        &next,
        "eff_01k0z6r1w8f4jy2m7q9v3x5pn1",
    )
    .await;

    assert_eq!(
        decline,
        Some(AssignmentDecline::RunnerUnable(
            RunnerUnableReason::RetainedWorkspaceUnavailable
        ))
    );
    assert!(!fixture.log.join("resume.args").exists());
}

#[tokio::test]
async fn unproven_retained_workspace_is_declined_ownership_unproven() {
    let mut fixture = failed_fixture(&[]);
    let workspace = retained_first_attempt(&mut fixture).await;
    let elsewhere = workspace.with_file_name("elsewhere");
    let next = continuation_of(&fixture.offer, BOOT, &elsewhere, &["build"], "cn1");

    let (decline, ready) = prepare_continued(
        &mut fixture.manager,
        &next,
        "eff_01k0z6r1w8f4jy2m7q9v3x5pn1",
    )
    .await;

    assert_eq!(
        decline,
        Some(AssignmentDecline::RunnerUnable(
            RunnerUnableReason::OwnershipUnproven
        ))
    );
    assert!(!ready);
    assert!(workspace.join("README").is_file());
}

#[tokio::test]
async fn refused_first_resume_fails_the_attempt_and_leaves_the_run_continuable() {
    let mut fixture = failed_fixture(&[]);
    let workspace = retained_first_attempt(&mut fixture).await;
    let first = fixture.offer.clone();
    fs::write(fixture.log.join("answer"), "refuse").unwrap();
    let refused = continuation_of(&first, BOOT, &workspace, &["build"], "cn1");

    let reports = execute_continued(&mut fixture, &refused).await;

    assert!(
        reports
            .iter()
            .all(|report| !matches!(report, ExecutionReport::Aborted { .. })),
        "{reports:#?}"
    );
    let payload = &finished_payload(&reports, &refused);
    assert_eq!(payload["outcome"]["outcome"], "failed");
    assert_eq!(
        payload["outcome"]["primaryIssue"]["node"],
        json!({ "id": "build", "role": "step" })
    );
    assert_eq!(
        payload["diagnostic"],
        json!({
            "stage": "tree_run_continuation_refused",
            "declineCause": "continuation_nodes_unsatisfied",
        })
    );
    assert!(payload.get("chosenOutcome").is_none());
    assert_eq!(payload["claimRelease"], json!(false));
    // The refused attempt keeps the workspace, reported for its own attempt.
    assert_eq!(
        retention_reports(&settled_observations(&mut fixture.manager).await),
        [(
            refused.assignment_id.clone(),
            refused.attempt_id.clone(),
            workspace.to_str().unwrap().to_owned(),
        )]
    );
    assert!(!cleanup_failed(&mut fixture.manager));
    acknowledge_retention(&mut fixture.manager);

    // A second continuation, whose prior attempt is the refused one, finds the home the
    // first attempt created through the chain and adopts the run again.
    fs::write(fixture.log.join("answer"), "continue").unwrap();
    fs::write(fixture.log.join("proceed"), b"").unwrap();
    let again = continuation_of(&refused, BOOT, &workspace, &["build"], "cn2");
    let reports = execute_continued(&mut fixture, &again).await;

    let run = created_run(&workspace, &first);
    assert_eq!(
        logged_lines(&fixture.log, "resume.args"),
        [
            format!("workflow run retry {} --from build --json", run.display()),
            format!("workflow run retry {} --from build --json", run.display()),
        ]
    );
    assert_eq!(chosen_outcome(&reports).as_deref(), Some("landed"));
}

#[tokio::test]
async fn a_cloud_stop_while_waiting_retains_the_workspace_and_continues_at_the_wait() {
    let mut fixture = fixture_with(
        TREE_DIGEST,
        "waiting",
        "null",
        &[
            ("TREE_TEST_WAIT_KIND", "external"),
            ("TREE_TEST_WAIT_SOURCE", "github"),
        ],
    );
    start(&mut fixture).await;
    wait_for_reports(&mut fixture.manager, |reports| {
        progress(reports)
            .iter()
            .any(|(_, _, state, _)| *state == "waiting")
    })
    .await;
    let workspace = PathBuf::from(
        logged_lines(&fixture.log, "create.args")
            .windows(2)
            .find(|pair| pair[0] == "--execution-root")
            .map(|pair| pair[1].clone())
            .unwrap(),
    );

    fixture.manager.finish_transport();
    stop_held_assignment(&mut fixture);
    let settled = settled_observations(&mut fixture.manager).await;

    // Back on the same boot, the session replays the retention report.
    fixture.manager.finish_transport();
    let replayed = fixture
        .manager
        .pending_observations(&std::collections::BTreeSet::new(), 100)
        .into_iter()
        .map(|pending| pending.observation)
        .collect::<Vec<_>>();
    let expected = [(
        fixture.offer.assignment_id.clone(),
        fixture.offer.attempt_id.clone(),
        workspace.to_str().unwrap().to_owned(),
    )];
    assert_eq!(retention_reports(&settled), expected);
    assert_eq!(retention_reports(&replayed), expected);
    acknowledge_retention(&mut fixture.manager);

    // Continued with no step named, the run resumes at its wait.
    let first = fixture.offer.clone();
    let resumed = resumes(&fixture.log);
    fs::write(fixture.log.join("answer"), "continue").unwrap();
    fs::write(fixture.log.join("proceed"), b"").unwrap();
    let next = continuation_of(&first, BOOT, &workspace, &[], "cn1");
    let reports = execute_continued(&mut fixture, &next).await;

    assert_eq!(resumes(&fixture.log), resumed + 1);
    assert_eq!(
        logged_lines(&fixture.log, "resume.args").last(),
        Some(&format!(
            "workflow run resume {} --json",
            created_run(&workspace, &first).display()
        ))
    );
    assert_eq!(chosen_outcome(&reports).as_deref(), Some("landed"));
}

/// The `sleep` the hanging `event` started in its process group, once it has started it.
async fn hanging_event(log: &Path) -> rustix::process::Pid {
    let recorded = log.join("hang.pid");
    loop {
        if let Ok(pid) = fs::read_to_string(&recorded)
            && pid.ends_with('\n')
        {
            return rustix::process::Pid::from_raw(pid.trim().parse().unwrap()).unwrap();
        }
        pause().await;
    }
}

/// Whether `process` has ended.
async fn ended(process: rustix::process::Pid) -> bool {
    for _ in 0..400 {
        match rustix::process::waitpid(Some(process), rustix::process::WaitOptions::NOHANG) {
            Ok(Some(_)) => return true,
            Err(_) if rustix::process::test_kill_process(process).is_err() => return true,
            _ => {}
        }
        pause().await;
    }
    false
}

/// A fixture whose run waits on an external wait, its `event` hanging.
fn hanging_event_fixture() -> Fixture {
    fixture_with(
        TREE_DIGEST,
        "waiting",
        "null",
        &[
            ("TREE_TEST_WAIT_KIND", "external"),
            ("TREE_TEST_WAIT_SOURCE", "github"),
            ("TREE_TEST_EVENT", "hang"),
        ],
    )
}

// An `event` still running when the assignment is cancelled is abandoned, its process
// group killed, and reported as nothing; the run is then cancelled.
#[tokio::test]
async fn hanging_event_is_abandoned_with_its_group_when_the_assignment_is_cancelled() {
    let mut fixture = hanging_event_fixture();
    start(&mut fixture).await;
    wait_for_waiting(&mut fixture).await;
    deliver(&mut fixture, delivery("wtd_01k0z6r1w8f4jy2m7q9v3x5abt"));
    let hang = hanging_event(&fixture.log).await;
    cancel_assignment(&mut fixture);
    let reports = finished_reports(&mut fixture.manager).await;

    assert!(
        ended(hang).await,
        "the event's process group was not killed"
    );
    assert_eq!(applications(&reports), []);
    cancel_arguments(&fixture.log);
    let Some(ExecutionReport::TreeFinished { outcome, .. }) = reports.last() else {
        panic!("expected a tree finish: {reports:#?}");
    };
    assert_eq!(outcome["outcome"], "cancelled");
    assert_eq!(chosen_outcome(&reports).as_deref(), Some("canceled"));
}

// A Cloud stop abandons a hanging `event` and settles without a terminal report.
#[tokio::test]
async fn hanging_event_does_not_delay_a_cloud_stop() {
    let mut fixture = hanging_event_fixture();
    start(&mut fixture).await;
    wait_for_waiting(&mut fixture).await;
    deliver(&mut fixture, delivery("wtd_01k0z6r1w8f4jy2m7q9v3x5abt"));
    let hang = hanging_event(&fixture.log).await;
    stop_held_assignment(&mut fixture);
    wait_for_assignment_settled(&mut fixture.manager, &fixture.offer.assignment_id).await;
    let reports = queued_assignment_reports(&mut fixture.manager, &fixture.offer.assignment_id);

    assert!(
        ended(hang).await,
        "the event's process group was not killed"
    );
    assert!(!fixture.log.join("cancel.args").exists());
    assert_eq!(applications(&reports), []);
    assert_eq!(terminal_count(&reports), 0);
}

/// An adopted run waiting on an external wait, which its next `resume` lands.
fn adopted_external_wait() -> Adopted {
    let waiting = adopted(
        record("waiting", None, 1, json!(["merge"])),
        Some(json!({
            "kind": "external",
            "since": "2026-07-23T00:00:05Z",
            "step": ["merge"],
            "then": "merge",
            "rule": { "source": "github", "event": "pull_request.merged" },
            "payload": {},
        })),
    );
    fs::write(waiting.log.join("proceed"), b"").unwrap();
    waiting
}

// An `event` that outlives the short-command bound is abandoned, its process group killed, and
// reported `refused` `event_command_failed`, the run's log naming the class `timeout`; the run
// goes on.
#[tokio::test]
async fn hanging_event_is_abandoned_with_its_group_once_its_bound_passes() {
    let waiting = adopted_external_wait();
    let run = adopt_run_at(
        &waiting,
        &[],
        "continue",
        "hang",
        &[delivery("wtd_01k0z6r1w8f4jy2m7q9v3x5abt")],
        TreeRunDependencies::new(None)
            .with_resume_intervals(TEST_INTERVALS)
            .with_command_bound(Duration::from_millis(300)),
    )
    .unwrap();
    let reports = Mutex::new(Vec::new());
    let end =
        crate::service::test_support::with_watchdog(run.drive(&RunEvent::default(), &|report| {
            reports.lock().unwrap().push(report);
            true
        }))
        .await
        .expect("the hanging event was not abandoned at its bound")
        .unwrap();

    assert!(
        ended(hanging_event(&waiting.log).await).await,
        "the event's process group was not killed"
    );
    assert_eq!(
        applications(&reports.into_inner().unwrap()),
        [TriggerDeliveryApplication {
            delivery_id: "wtd_01k0z6r1w8f4jy2m7q9v3x5abt".to_owned(),
            outcome: TriggerDeliveryOutcome::Refused {
                code: "event_command_failed".to_owned(),
            },
            observation: None,
        }]
    );
    let failed = failure_lines(&read_run_log(&waiting.private), "event_command_failed");
    assert_eq!(failed.len(), 1, "{failed:#?}");
    assert!(failed[0].contains("class=timeout"), "{}", failed[0]);
    assert!(!failed[0].contains("kind="), "{}", failed[0]);
    succeeded_with(&end, "landed");
}

// A command that cannot be launched is refused, the run's log naming the class
// `launch_error` and the I/O error's kind; the start's own stop or the runner's lift that
// cannot be launched leaves the pending stop unlifted, the log naming the same.
#[tokio::test]
async fn commands_that_cannot_be_launched_log_their_class_and_error_kind() {
    // With the start's own stop the runner puts it back first; without one it only lifts.
    for (start_stop, command) in [(Some("review"), "pause"), (None, "unpause")] {
        let mut fixture =
            pending_fixture("owned", vec![delivery("wtd_01k0z6r1w8f4jy2m7q9v3x5abt")]);
        let tree = fixture.offer.execution_spec.workflow_tree.as_mut().unwrap();
        tree.stop_before = start_stop.map(str::to_owned);
        fs::write(fixture.log.join("unlaunchable"), b"").unwrap();
        let reports = execute(&mut fixture).await;

        assert_eq!(
            applications(&reports),
            [TriggerDeliveryApplication {
                delivery_id: "wtd_01k0z6r1w8f4jy2m7q9v3x5abt".to_owned(),
                outcome: TriggerDeliveryOutcome::Refused {
                    code: "event_command_failed".to_owned(),
                },
                observation: None,
            }],
            "{command}"
        );
        let log = run_log(&fixture);
        for code in ["event_command_failed", "tree_run_pending_stop_unlifted"] {
            let failed = failure_lines(&log, code);
            assert_eq!(failed.len(), 1, "{command}: {failed:#?}");
            assert!(
                failed[0].contains("class=launch_error"),
                "{command}: {}",
                failed[0]
            );
            assert!(
                failed[0].contains("kind=NotFound"),
                "{command}: {}",
                failed[0]
            );
        }
    }
}

// The run's log keeps at most its cap of command output and then ends with one truncation
// line, however much later commands write.
#[tokio::test]
async fn run_log_stops_growing_at_its_cap_with_one_truncation_line() {
    let waiting = adopted_external_wait();
    // The `event` and the `resume` after it each write 40 MiB, together past the cap.
    fs::write(waiting.log.join("noise"), (40 * 1024 * 1024).to_string()).unwrap();
    let run = adopt_run_with(
        &waiting,
        &[],
        "continue",
        "owned",
        &[delivery("wtd_01k0z6r1w8f4jy2m7q9v3x5abt")],
    )
    .unwrap();
    let end = run.drive(&RunEvent::default(), &|_| true).await.unwrap();
    succeeded_with(&end, "landed");

    let log = fs::read(waiting.private.join("tree-run.log")).unwrap();
    let cap = usize::try_from(super::command::MAXIMUM_LOG_BYTES).unwrap();
    assert_eq!(log.len(), cap + super::command::LOG_TRUNCATED.len());
    assert!(log.ends_with(super::command::LOG_TRUNCATED));
}

/// An export of a result `write_result` writes: its name, its entry in `result.json` and the
/// bytes of the carrier its entry's `path` names under `exports/`, when one is written.
struct StagedExport {
    name: String,
    entry: Value,
    carrier: Option<Vec<u8>>,
}

/// The `result.json` entry of an available export of `kind` whose carrier is
/// `exports/<ordinal>`, recorded of `size_bytes`.
fn available_entry(kind: &str, ordinal: usize, size_bytes: Value) -> Value {
    json!({
        "state": "available",
        "kind": kind,
        "mediaType": if kind == "json" { "application/json" } else { "text/plain" },
        "path": format!("exports/{ordinal:04}"),
        "sizeBytes": size_bytes,
        "digest": { "algorithm": "sha256", "value": "0".repeat(64) },
    })
}

/// An available text export `name` at `exports/<ordinal>` whose carrier holds `bytes`, its
/// recorded size theirs.
fn text_export(name: &str, ordinal: usize, bytes: &[u8]) -> StagedExport {
    StagedExport {
        name: name.to_owned(),
        entry: available_entry("text", ordinal, json!(bytes.len())),
        carrier: Some(bytes.to_vec()),
    }
}

/// An available text export `name` at `exports/<ordinal>` recorded of `size_bytes`, with
/// no carrier written.
fn unwritten_text_export(name: &str, ordinal: usize, size_bytes: u64) -> StagedExport {
    StagedExport {
        name: name.to_owned(),
        entry: available_entry("text", ordinal, json!(size_bytes)),
        carrier: None,
    }
}

/// An export `name` the result lists unavailable for `reason`.
fn unavailable_export(name: &str, reason: &str) -> StagedExport {
    StagedExport {
        name: name.to_owned(),
        entry: json!({ "state": "unavailable", "reason": reason }),
        carrier: None,
    }
}

/// The text `repairRequest` carries in the exports of a `broken` run: two lines, one with a
/// character outside ASCII.
const REPAIR_REQUEST: &str = "Repair the build.\nThe linker failed on café.o.\n";

/// The exports of the result a `broken` run publishes: `buildLog`, a text past the one-text
/// bound with no carrier written, `empty`, a text of no bytes, `missing`, unavailable,
/// `repairRequest`, a text of `REPAIR_REQUEST`, and `summary`, a JSON export.
fn broken_run_exports() -> Vec<StagedExport> {
    let summary = br#"{"failed":1}"#;
    vec![
        unwritten_text_export("buildLog", 1, 70_000),
        text_export("empty", 2, b""),
        unavailable_export("missing", "source_failed"),
        text_export("repairRequest", 3, REPAIR_REQUEST.as_bytes()),
        StagedExport {
            name: "summary".to_owned(),
            entry: available_entry("json", 4, json!(summary.len())),
            carrier: Some(summary.to_vec()),
        },
    ]
}

/// Writes under `run` the `result.json` of the result at `relative`, `result` with `exports`
/// as its `exports`, and each export's carrier.
fn write_result(run: &Path, relative: &str, mut result: Value, exports: &[StagedExport]) {
    let directory = run.join(relative);
    fs::create_dir_all(directory.join("exports")).unwrap();
    result["exports"] = Value::Object(
        exports
            .iter()
            .map(|export| (export.name.clone(), export.entry.clone()))
            .collect(),
    );
    fs::write(
        directory.join("result.json"),
        serde_json::to_vec(&result).unwrap(),
    )
    .unwrap();
    for export in exports {
        if let Some(carrier) = &export.carrier {
            let path = export.entry["path"].as_str().unwrap();
            fs::write(directory.join(path), carrier).unwrap();
        }
    }
}

/// The run directory as the fixture's stage `exited` leaves it.
fn exited_stage(log: &Path) -> PathBuf {
    let run = log.join("stages/exited");
    fs::create_dir_all(&run).unwrap();
    run
}

/// Stages, for the fixture's stage `exited`, the result the run's current attempt published:
/// a `state.json` recording attempt 1 `state` with `published_result()`, and that result,
/// `result` with `exports`, as `write_result` writes it.
fn stage_result(log: &Path, state: &str, result: Value, exports: &[StagedExport]) {
    let run = exited_stage(log);
    fs::write(
        run.join("state.json"),
        attempt_state(state, published_result(), json!([])),
    )
    .unwrap();
    write_result(&run, "attempts/000001/result", result, exports);
}

/// Executes a run that exits `outcome`, with `variables` added to the daemon's environment
/// and `staging` given the fixture's log first, and returns its reports, its run event and
/// its offer.
async fn executed_recorded(
    outcome: &str,
    variables: &[(&str, &str)],
    staging: impl FnOnce(&Path),
) -> (
    Vec<ExecutionReport>,
    serde_json::Map<String, Value>,
    AssignmentOffer,
) {
    let (recorder, capture) = crate::telemetry::test_recorder("rbt_fixture");
    let mut fixture = fixture_recording(TREE_DIGEST, "exited", outcome, variables, Some(recorder));
    staging(&fixture.log);
    let reports = execute(&mut fixture).await;
    (reports, capture.event("runner.run"), fixture.offer)
}

/// The exit of the tree finish that ends `reports`.
fn finished_exit(reports: &[ExecutionReport]) -> &TreeExit {
    let Some(ExecutionReport::TreeFinished { exit, .. }) = reports.last() else {
        panic!("expected a tree finish: {reports:#?}");
    };
    exit
}

/// `payload` without its `exports`.
fn without_exports(mut payload: Value) -> Value {
    payload.as_object_mut().unwrap().remove("exports");
    payload
}

fn carried(name: &str, text: &str) -> TreeExport {
    TreeExport::with_text(name, text).unwrap()
}

fn sized(name: &str, size: u64) -> TreeExport {
    TreeExport::by_size(name, size).unwrap()
}

// A run that exits with a workflow outcome reports the text exports its current attempt's
// result lists available, in the result's order: one past the one-text bound by its recorded
// size, unread, and the others with their text, an empty one included. An unavailable export
// and one of another kind are not listed, and nothing else of the finish changes.
#[tokio::test]
async fn exited_run_reports_the_available_text_exports_its_result_lists() {
    let (unstaged, _, offer) = executed_recorded("\"broken\"", &[], |_| {}).await;
    let (reports, run, _) = executed_recorded("\"broken\"", &[], |log| {
        stage_result(
            log,
            "succeeded",
            json!({ "outcome": "succeeded" }),
            &broken_run_exports(),
        );
    })
    .await;

    let expected = vec![
        sized("buildLog", 70_000),
        carried("empty", ""),
        carried("repairRequest", REPAIR_REQUEST),
    ];
    assert_eq!(finished_exit(&reports).exports, expected);
    let payload = finished_payload(&reports, &offer);
    assert_eq!(
        payload["exports"],
        json!([
            { "name": "buildLog", "size": 70_000 },
            { "name": "empty", "size": 0, "text": "" },
            {
                "name": "repairRequest",
                "size": REPAIR_REQUEST.len(),
                "text": REPAIR_REQUEST,
            },
        ])
    );
    assert_eq!(
        without_exports(payload),
        finished_payload(&unstaged, &offer)
    );
    assert_eq!(run.get("um.run.export_read_failure"), None);
}

// The finish a run that exits with text exports encodes is the protocol fixture
// `runner-execution-finished-tree-exports.json`, which the Gateway's suite decodes as a
// session does.
#[tokio::test]
async fn exited_run_with_text_exports_encodes_the_finish_the_gateway_admits() {
    let (reports, _, offer) = executed_recorded("\"broken\"", &[], |log| {
        stage_result(
            log,
            "succeeded",
            json!({ "outcome": "succeeded" }),
            &broken_run_exports(),
        );
    })
    .await;

    let Some(finished) = reports.last() else {
        panic!("expected a terminal report");
    };
    let frame = encoded_frame(finished, &offer);
    let fixture = fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../tests/fixtures/runner-protocol/v1/valid/runner-execution-finished-tree-exports.json"
    ))
    .unwrap();
    assert_eq!(frame, serde_json::from_slice::<Value>(&fixture).unwrap());
}

// A result that lists no available text export carries no `exports` member, and the
// finish is the one of the same run with nothing staged.
#[tokio::test]
async fn result_without_an_available_text_export_finishes_without_the_member() {
    let (unstaged, _, offer) = executed_recorded("\"broken\"", &[], |_| {}).await;
    let (reports, run, _) = executed_recorded("\"broken\"", &[], |log| {
        let summary = br#"{"failed":1}"#;
        stage_result(
            log,
            "succeeded",
            json!({ "outcome": "succeeded" }),
            &[
                unavailable_export("missing", "source_failed"),
                StagedExport {
                    name: "summary".to_owned(),
                    entry: available_entry("json", 1, json!(summary.len())),
                    carrier: Some(summary.to_vec()),
                },
            ],
        );
    })
    .await;

    let payload = finished_payload(&reports, &offer);
    assert_eq!(payload.get("exports"), None);
    assert_eq!(payload, finished_payload(&unstaged, &offer));
    assert_eq!(run.get("um.run.export_read_failure"), None);
}

// Texts are carried while each is within the one-text bound and all carried within the total;
// one past it is listed by size, a later one of no bytes still carried; only the first 64
// exports are listed, the 65th recorded `export_list_truncated`; and a finish whose texts
// escape to more than an ordinary frame still encodes.
#[tokio::test]
async fn exports_past_a_bound_are_listed_by_size_or_not_at_all() {
    let full = vec![b'a'; 65_536];
    let (reports, run, _) = executed_recorded("\"broken\"", &[], |log| {
        stage_result(
            log,
            "succeeded",
            json!({ "outcome": "succeeded" }),
            &[
                text_export("a", 1, &full),
                text_export("b", 2, &full),
                text_export("c", 3, b"0123456789"),
                text_export("d", 4, b""),
            ],
        );
    })
    .await;
    let full = String::from_utf8(full).unwrap();
    assert_eq!(
        finished_exit(&reports).exports,
        vec![
            carried("a", &full),
            carried("b", &full),
            sized("c", 10),
            carried("d", ""),
        ]
    );
    assert_eq!(run.get("um.run.export_read_failure"), None);

    let names = (0..70).map(|n| format!("e{n:02}")).collect::<Vec<_>>();
    let (reports, run, _) = executed_recorded("\"broken\"", &[], |log| {
        let exports = names
            .iter()
            .zip(1..)
            .map(|(name, ordinal)| text_export(name, ordinal, b"x"))
            .collect::<Vec<_>>();
        stage_result(
            log,
            "succeeded",
            json!({ "outcome": "succeeded" }),
            &exports,
        );
    })
    .await;
    assert_eq!(
        finished_exit(&reports).exports,
        names[..64]
            .iter()
            .map(|name| carried(name, "x"))
            .collect::<Vec<_>>()
    );
    assert_eq!(run["um.run.export_read_failure"], "export_list_truncated");

    let control = "\u{1}".repeat(65_536);
    let (reports, _, offer) = executed_recorded("\"broken\"", &[], |log| {
        stage_result(
            log,
            "succeeded",
            json!({ "outcome": "succeeded" }),
            &[
                text_export("a", 1, control.as_bytes()),
                text_export("b", 2, control.as_bytes()),
            ],
        );
    })
    .await;
    assert_eq!(
        finished_exit(&reports).exports,
        vec![carried("a", &control), carried("b", &control)]
    );
    assert!(
        encoded_frame_bytes(reports.last().unwrap(), &offer).len() > MAXIMUM_ORDINARY_FRAME_BYTES
    );
}

// An export the runner cannot read is left out of a finish that is otherwise the run's, never
// aborted, and the run event records the fault's class: beside a readable `repairRequest`, a
// carrier that is absent or a symbolic link, one shorter than its recorded size or not UTF-8,
// and an entry whose path or size is not the engine's; and, with nothing listed, a result
// that cannot be found or read.
#[tokio::test]
async fn export_that_cannot_be_read_is_left_out_and_its_class_recorded() {
    let (unstaged, _, offer) = executed_recorded("\"broken\"", &[], |_| {}).await;
    let unstaged = finished_payload(&unstaged, &offer);
    fn succeeded() -> Value {
        json!({ "outcome": "succeeded" })
    }
    fn repair() -> StagedExport {
        text_export("repairRequest", 2, REPAIR_REQUEST.as_bytes())
    }
    fn beside_repair(faulty: StagedExport) -> impl FnOnce(&Path) {
        move |log: &Path| stage_result(log, "succeeded", succeeded(), &[faulty, repair()])
    }
    type Staging = Box<dyn FnOnce(&Path)>;
    let rows: Vec<(&str, Staging, &str)> = vec![
        (
            "absent carrier",
            Box::new(beside_repair(unwritten_text_export("faulty", 1, 5))),
            "export_carrier_unavailable",
        ),
        (
            "linked carrier",
            Box::new(|log: &Path| {
                stage_result(
                    log,
                    "succeeded",
                    succeeded(),
                    &[unwritten_text_export("faulty", 1, 5), repair()],
                );
                std::os::unix::fs::symlink(
                    "0002",
                    exited_stage(log).join("attempts/000001/result/exports/0001"),
                )
                .unwrap();
            }),
            "export_carrier_unavailable",
        ),
        (
            "short carrier",
            Box::new(beside_repair(StagedExport {
                carrier: Some(b"short".to_vec()),
                ..unwritten_text_export("faulty", 1, 10)
            })),
            "export_size_mismatch",
        ),
        (
            "carrier not UTF-8",
            Box::new(beside_repair(text_export("faulty", 1, &[0xff, 0xfe]))),
            "export_not_utf8",
        ),
        (
            "path out of the result",
            Box::new(beside_repair(StagedExport {
                entry: json!({
                    "state": "available",
                    "kind": "text",
                    "mediaType": "text/plain",
                    "path": "../../run.json",
                    "sizeBytes": 5,
                }),
                ..unwritten_text_export("faulty", 1, 5)
            })),
            "export_entry_invalid",
        ),
        (
            "size a string",
            Box::new(beside_repair(StagedExport {
                name: "faulty".to_owned(),
                entry: available_entry("text", 1, json!("5")),
                carrier: Some(b"12345".to_vec()),
            })),
            "export_entry_invalid",
        ),
        (
            "state record absent",
            Box::new(|log: &Path| {
                write_result(
                    &exited_stage(log),
                    "attempts/000001/result",
                    succeeded(),
                    &[repair()],
                );
            }),
            "export_result_unavailable",
        ),
        (
            "result not published",
            Box::new(|log: &Path| {
                let run = exited_stage(log);
                fs::write(
                    run.join("state.json"),
                    attempt_state(
                        "succeeded",
                        json!({ "status": "not_published", "reason": "publication_pending" }),
                        json!([]),
                    ),
                )
                .unwrap();
                write_result(&run, "attempts/000001/result", succeeded(), &[repair()]);
            }),
            "export_result_unavailable",
        ),
        (
            "result not JSON",
            Box::new(|log: &Path| {
                stage_result(log, "succeeded", succeeded(), &[repair()]);
                fs::write(
                    exited_stage(log).join("attempts/000001/result/result.json"),
                    b"{\"exports\":",
                )
                .unwrap();
            }),
            "export_result_unavailable",
        ),
    ];
    for (row, staging, class) in rows {
        let (reports, run, _) = executed_recorded("\"broken\"", &[], staging).await;

        let listed = if class == "export_result_unavailable" {
            Vec::new()
        } else {
            vec![carried("repairRequest", REPAIR_REQUEST)]
        };
        assert_eq!(finished_exit(&reports).exports, listed, "{row}");
        assert_eq!(
            without_exports(finished_payload(&reports, &offer)),
            unstaged,
            "{row}"
        );
        assert_eq!(run["um.run.export_read_failure"], class, "{row}");
    }
}

// A text that holds a NUL is carried as its file holds it.
#[tokio::test]
async fn text_holding_a_nul_is_carried_as_its_file_holds_it() {
    let (reports, run, _) = executed_recorded("\"broken\"", &[], |log| {
        stage_result(
            log,
            "succeeded",
            json!({ "outcome": "succeeded" }),
            &[text_export("note", 1, b"before\0after")],
        );
    })
    .await;

    assert_eq!(
        finished_exit(&reports).exports,
        vec![carried("note", "before\0after")]
    );
    assert_eq!(run.get("um.run.export_read_failure"), None);
}

// A run that failed and chose its `onFailure` outcome reports the text export its result
// lists available and not the one its failed step could not produce.
#[tokio::test]
async fn failed_run_choosing_its_on_failure_outcome_reports_its_available_text_exports() {
    let (reports, run, _) = executed_recorded(
        "\"blocked\"",
        &[("TREE_TEST_RESULT", BUILD_FAILED)],
        |log| {
            let (_, issue) = build_failure();
            stage_result(
                log,
                "workflow_failed",
                json!({ "outcome": "failed", "primaryIssue": issue }),
                &[
                    text_export("plan", 1, b"Split the build.\n"),
                    unavailable_export("verdict", "source_failed"),
                ],
            );
        },
    )
    .await;

    let Some(ExecutionReport::TreeFinished { outcome, .. }) = reports.last() else {
        panic!("expected a tree finish: {reports:#?}");
    };
    assert_eq!(outcome["outcome"], "failed");
    assert_eq!(
        finished_exit(&reports).exports,
        vec![carried("plan", "Split the build.\n")]
    );
    assert_eq!(run.get("um.run.export_read_failure"), None);
}

// A continuation reports the exports of the attempt that exited the run, the current attempt
// `state.json` names, not an earlier attempt's.
#[tokio::test]
async fn continuation_reports_the_exports_of_the_attempt_that_exited() {
    let adopted = adopted(record("exited", Some("landed"), 2, json!([])), None);
    let attempt = |number: u64, state: &str| {
        json!({
            "attemptNumber": number,
            "state": state,
            "result": {
                "status": "published",
                "relativeDirectory": format!("attempts/{number:06}/result"),
            },
            "progress": { "steps": [] },
        })
    };
    fs::write(
        adopted.run.join("state.json"),
        serde_json::to_vec(&json!({
            "schemaVersion": 1,
            "currentAttemptNumber": 2,
            "attempts": [attempt(1, "continued"), attempt(2, "succeeded")],
        }))
        .unwrap(),
    )
    .unwrap();
    for (relative, text) in [
        ("attempts/000001/result", "first attempt"),
        ("attempts/000002/result", "second attempt"),
    ] {
        write_result(
            &adopted.run,
            relative,
            json!({ "outcome": "succeeded" }),
            &[text_export("note", 1, text.as_bytes())],
        );
    }
    let (end, _) = drive_adopted(&adopted, &[], "").await;

    let TreeConclusion::Terminal { exit, .. } = end.conclusion() else {
        panic!("an exited record has a result: {end:#?}");
    };
    assert_eq!(exit.exports, vec![carried("note", "second attempt")]);
    assert_eq!(end.export_failure, None);
}

// An exit that is not the run's own workflow outcome reports no export and records no class:
// a run that ended `canceled`, and a cancellation that reached an adopted run's first resume
// before any attempt started.
#[tokio::test]
async fn exit_that_is_not_a_workflow_outcome_reports_no_export() {
    let (reports, run, _) = executed_recorded("\"canceled\"", &[], |log| {
        stage_result(
            log,
            "succeeded",
            json!({ "outcome": "succeeded" }),
            &[text_export("note", 1, b"left")],
        );
    })
    .await;
    assert_eq!(finished_exit(&reports).exports, Vec::new());
    assert_eq!(run.get("um.run.export_read_failure"), None);

    let adopted = adopted(record("exited", Some("landed"), 1, json!([])), None);
    write_attempt(&adopted.run, "succeeded", published_result(), json!([]));
    write_result(
        &adopted.run,
        "attempts/000001/result",
        json!({ "outcome": "succeeded" }),
        &[text_export("note", 1, b"earlier")],
    );
    let end = cancel_unstarted_resume(&adopted, CancellationReason::UserRequest).await;
    let TreeConclusion::Terminal { exit, .. } = end.conclusion() else {
        panic!("a cancelled first resume has a result: {end:#?}");
    };
    assert_eq!(exit, unreported_exit());
    assert_eq!(end.export_failure, None);
}

/// A tree whose root is one `cmd` step that writes a text and a JSON document and exports
/// both. Its step names its program `sh`, not a path, as the built `useful` requires.
const TEXT_EXPORT_TREE_FILES: &[TreeFile] = &[
    TreeFile {
        path: "workflow.yaml",
        bytes: br#"schemaVersion: 1
name: report
steps:
  write:
    kind: cmd
    command:
      argv: [sh, -c, "printf 'Repair the build.\\nIt failed.\\n' > note.txt && printf '{\"failed\":1}' > summary.json"]
    outputs:
      note: {kind: text, from: path, path: note.txt}
      summary: {kind: json, from: path, path: summary.json, schema: summary.schema.json}
exports:
  note: {ref: outputs.write.note}
  summary: {ref: outputs.write.summary}
"#,
        executable: false,
    },
    TreeFile {
        path: "summary.schema.json",
        bytes: br#"{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object"}"#,
        executable: false,
    },
];

const CLAUDE_LOGIN_TREE: &[TreeFile] = &[
    TreeFile {
        path: "workflow.yaml",
        bytes: br#"schemaVersion: 1
name: claudeLogin
requires:
  integrations:
    claude_code: {}
agentProfiles:
  coding:
    harness:
      kind: claude_code
      config: {model: fixture/claude, effort: high}
steps:
  check:
    kind: agent
    agent:
      profile: coding
      systemPrompt: prompt.md
      message:
        text: [{file: prompt.md}]
"#,
        executable: false,
    },
    TreeFile {
        path: "prompt.md",
        bytes: b"Complete the fixture.",
        executable: false,
    },
];

fn useful_with_claude_login_fixture(directory: &Path) -> PathBuf {
    let claude = directory.join("claude");
    fs::write(
        &claude,
        r#"#!/bin/sh
set -eu
case "${1-}" in
  --version)
    echo '2.1.321 (Claude Code)'
    exit 0
    ;;
  --help)
    cat <<'HELP'
Usage: claude [options] [command] [prompt]
Options:
  -p, --print Print response
  --input-format <format> Input format: stream-json
  --output-format <format> Output format: stream-json
  --verbose Verbose mode
  --include-partial-messages Include chunks
  --forward-subagent-text Forward text
  --session-id <uuid> Use session
  --permission-mode <mode> Permission mode
  --setting-sources <sources> Setting sources
  --settings <file-or-json> Load settings
  --model <model> Model
  --effort <level> Effort
  --bare Context via --append-system-prompt[-file]
  --allowedTools, --allowed-tools <tools...> Allow tools
  --mcp-config <configs...> Load MCP servers from JSON files or strings
HELP
    exit 0
    ;;
esac
generation=$(cat "$CLAUDE_CONFIG_DIR/generation")
test "$generation" = "$(cat "${0%/*}/expected-generation")"
test -z "${CLAUDE_CODE_OAUTH_TOKEN+x}"
printf 'called\n' >> "${0%/*}/claude-calls"
model=
session=
previous=
for argument in "$@"; do
  if test "$previous" = --model; then model=$argument; fi
  if test "$previous" = --session-id; then session=$argument; fi
  previous=$argument
done
IFS= read -r _ || :
printf '{"type":"system","subtype":"init","cwd":"%s","session_id":"%s","model":"%s","permissionMode":"auto","claude_code_version":"2.1.321"}\n' "$PWD" "$session" "$model"
if test -f "${0%/*}/limit-first-generation" && test "$generation" = 1; then
  printf '{"type":"rate_limit_event","rate_limit_info":{"status":"rejected","rateLimitType":"seven_day","resetsAt":4102444800},"session_id":"%s"}\n' "$session"
  printf '{"type":"result","subtype":"error_during_execution","is_error":true,"terminal_reason":"usage_limit_exceeded","session_id":"%s"}\n' "$session"
  exit 0
fi
printf '{"type":"stream_event","event":{"type":"message_start","message":{"id":"msg-login","type":"message","role":"assistant","content":[],"model":"%s","usage":{"input_tokens":1,"output_tokens":0}}},"session_id":"%s","parent_tool_use_id":null}\n' "$model" "$session"
printf '{"type":"stream_event","event":{"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}},"session_id":"%s","parent_tool_use_id":null}\n' "$session"
printf '{"type":"stream_event","event":{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"ok"}},"session_id":"%s","parent_tool_use_id":null}\n' "$session"
printf '{"type":"assistant","message":{"id":"msg-login","type":"message","role":"assistant","content":[{"type":"text","text":"ok"}],"model":"%s"},"parent_tool_use_id":null,"session_id":"%s"}\n' "$model" "$session"
printf '{"type":"stream_event","event":{"type":"content_block_stop","index":0},"session_id":"%s","parent_tool_use_id":null}\n' "$session"
printf '{"type":"stream_event","event":{"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":1}},"session_id":"%s","parent_tool_use_id":null}\n' "$session"
printf '{"type":"stream_event","event":{"type":"message_stop"},"session_id":"%s","parent_tool_use_id":null}\n' "$session"
printf '{"type":"result","subtype":"success","is_error":false,"terminal_reason":"completed","result":"ok","session_id":"%s"}\n' "$session"
"#,
    )
    .unwrap();
    let useful = directory.join("useful-with-claude");
    std::os::unix::fs::symlink(built_useful(), directory.join("useful-real")).unwrap();
    fs::write(
        &useful,
        r#"#!/bin/sh
export PATH="${0%/*}:$PATH"
exec "${0%/*}/useful-real" "$@"
"#,
    )
    .unwrap();
    for executable in [&claude, &useful] {
        fs::set_permissions(executable, fs::Permissions::from_mode(0o700)).unwrap();
    }
    useful
}

#[tokio::test]
async fn a_tree_records_claude_login_use_against_the_generation_the_step_received() {
    use crate::agent_login::directory::LoginDirectory;
    use crate::agent_login::readiness::{ReadinessDocument, UseOutcome, readiness_path};
    use crate::agent_login::setup::{AgentLoginSetup, SetupOutcome};
    use crate::agent_login::sign_in::{FAKE_SIGN_IN_ID, fake_sign_in_program};
    use crate::control_protocol::CredentialMode;
    use crate::service::control::{AdmissionAgentLogins, LiveStatus};
    use crate::service::test_support::{FakeAgentLoginCloud, fake_agent_login_setup};

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    enum LoginChange {
        None,
        BeforeStart,
        ReplaceWhileWaiting,
    }

    for change in [
        LoginChange::None,
        LoginChange::BeforeStart,
        LoginChange::ReplaceWhileWaiting,
    ] {
        let waits = change == LoginChange::ReplaceWhileWaiting;
        let generation = if matches!(
            change,
            LoginChange::BeforeStart | LoginChange::ReplaceWhileWaiting
        ) {
            2
        } else {
            1
        };
        let state = tempfile::tempdir().unwrap();
        let home = state.path().join("service-home");
        fs::create_dir(&home).unwrap();
        let mut fixture = fixture_sourced(
            TREE_DIGEST,
            "exited",
            "null",
            &[("HOME", home.to_str().unwrap())],
            None,
            tuned(super::command::SHORT_COMMAND_BOUND),
            fixture_source_broker,
            OfferedTree {
                files: CLAUDE_LOGIN_TREE,
                useful: useful_with_claude_login_fixture,
            },
        );
        let expected_generation = fixture._temporary.path().join("expected-generation");
        let limit_first_generation = fixture._temporary.path().join("limit-first-generation");
        fs::write(
            &expected_generation,
            if waits {
                "1".to_owned()
            } else {
                generation.to_string()
            },
        )
        .unwrap();
        if waits {
            fs::write(&limit_first_generation, []).unwrap();
        }
        let tree = fixture.offer.execution_spec.workflow_tree.as_mut().unwrap();
        tree.digest = validated_digest(&built_useful(), CLAUDE_LOGIN_TREE);
        tree.bindings = json!({});
        tree.resolution = json!({});
        tree.stop_before = None;
        fixture.offer.credential_mode = Some(CredentialMode::Cloud);
        let directory = LoginDirectory::beside(&state.path().join("runner-state.json"));
        keep_agent_logins_in(&mut fixture.manager, directory.clone());
        let cloud = FakeAgentLoginCloud::new();
        cloud.answer_credential_providers(Ok(Vec::new()));
        let (recorder, _capture) =
            crate::telemetry::test_recorder("rbt_01k0z6r1w8f4jy2m7q9v3x5abe");
        let (claude, codex) = fake_sign_in_program(state.path());
        let setup = Arc::new(AgentLoginSetup::new(
            fake_agent_login_setup(Arc::clone(&cloud), &home, state.path(), recorder)
                .with_sign_ins(Some(claude), Some(codex))
                .unwrap(),
            || time::OffsetDateTime::from_unix_timestamp(1_794_450_000).unwrap(),
        ));
        setup.install_sign_in_for_test(FAKE_SIGN_IN_ID, 1);
        cloud.answer_assignment_sign_in(1);
        let status = Arc::new(LiveStatus::new(
            "rbt_01k0z6r1w8f4jy2m7q9v3x5abe".to_owned(),
            "rrc_01k0z6r1w8f4jy2m7q9v3x5abe".to_owned(),
            None,
        ));
        fixture
            .manager
            .set_up_agent_logins_with(AdmissionAgentLogins::new(&setup, status));

        assert_eq!(
            prepare_offered(&mut fixture.manager, &fixture.offer).await,
            None
        );
        let readiness = || {
            ReadinessDocument::load(&readiness_path(directory.path()))
                .unwrap()
                .unwrap()
        };
        let admitted = readiness();
        let login = admitted
            .sign_ins
            .iter()
            .find(|sign_in| sign_in.id == FAKE_SIGN_IN_ID)
            .unwrap();
        assert_eq!(login.generation, 1);
        assert_eq!(login.last_use, None);
        if change == LoginChange::BeforeStart {
            setup.install_sign_in_for_test(FAKE_SIGN_IN_ID, 2);
            cloud.answer_assignment_sign_in(2);
            assert!(matches!(setup.run_pass().await, SetupOutcome::Recorded(_)));
        }
        start_offered(&mut fixture.manager, &fixture.offer).spawn();
        if waits {
            let expected = TreeProgressWaitCredential::new(vec![
                TreeProgressWaitCredentialRequirement::unmet(
                    TreeProgressCredentialSubject::Provider("claude_code"),
                    "exhausted",
                    &["member", "org"],
                    Some("2100-01-01T00:00:00Z"),
                )
                .unwrap(),
            ])
            .unwrap();
            let reported_wait = std::cell::OnceCell::new();
            wait_for_reports(&mut fixture.manager, |reports| {
                reports.iter().any(|report| match report {
                    ExecutionReport::TreeProgress { progress, .. }
                        if let Some(wait) = &progress.wait =>
                    {
                        reported_wait.get_or_init(|| wait.clone());
                        true
                    }
                    _ => report.is_terminal(),
                })
            })
            .await;
            let wait = reported_wait.into_inner().expect("the agent did not wait");
            assert_eq!(wait.kind, "credential", "{change:?}");
            assert_eq!(wait.step, [json!("check")], "{change:?}");
            assert_eq!(wait.credential, Some(expected), "{change:?}");
            fs::write(expected_generation, "2").unwrap();
            setup.install_sign_in_for_test(FAKE_SIGN_IN_ID, 2);
            cloud.answer_assignment_sign_in(2);
            assert!(matches!(setup.run_pass().await, SetupOutcome::Recorded(_)));
        }
        let reports = finished_reports(&mut fixture.manager).await;
        assert!(
            matches!(
                reports.last(),
                Some(ExecutionReport::TreeFinished { outcome, .. }) if outcome["outcome"] == "succeeded"
            ),
            "{change:?}: {reports:#?}"
        );
        assert_eq!(
            logged_lines(fixture._temporary.path(), "claude-calls").len(),
            if waits { 2 } else { 1 },
            "{change:?}"
        );
        if waits {
            assert!(control_applications(&reports).is_empty(), "{change:?}");
            // A progress report of the continuing attempt can still carry the wait it
            // continues, so the reports count as one wait while they name the same one.
            let mut waited = reported_waits(&reports, &fixture.offer)
                .into_iter()
                .map(|(wait, _)| wait)
                .collect::<Vec<_>>();
            waited.dedup();
            assert_eq!(waited.len(), 1, "{change:?}: {waited:#?}");
        }
        assert!(matches!(setup.run_pass().await, SetupOutcome::Recorded(_)));

        let recorded = readiness();
        let login = recorded
            .sign_ins
            .iter()
            .find(|sign_in| sign_in.id == FAKE_SIGN_IN_ID)
            .unwrap();
        assert_eq!(login.generation, generation);
        assert_eq!(login.last_use, Some(UseOutcome::Accepted));
    }
}

// The result the built `useful` publishes for a root that exports a text and a JSON
// document is reported with the text alone, its bytes as the step wrote them.
#[tokio::test]
async fn result_the_built_useful_publishes_reports_its_text_export() {
    let digest = validated_digest(&built_useful(), TEXT_EXPORT_TREE_FILES);
    let mut fixture = fixture_sourced(
        TREE_DIGEST,
        "exited",
        "null",
        &[],
        None,
        tuned(super::command::SHORT_COMMAND_BOUND),
        fixture_source_broker,
        OfferedTree {
            files: TEXT_EXPORT_TREE_FILES,
            useful: |_| built_useful(),
        },
    );
    let tree = fixture.offer.execution_spec.workflow_tree.as_mut().unwrap();
    tree.digest = digest;
    tree.bindings = json!({});
    tree.resolution = json!({});
    tree.stop_before = None;
    let reports = execute(&mut fixture).await;

    assert_eq!(
        finished_exit(&reports).exports,
        vec![carried("note", "Repair the build.\nIt failed.\n")]
    );
}

const RECORD_TREE: &[TreeFile] = &[TreeFile {
    path: "workflow.yaml",
    bytes: br#"schemaVersion: 1
name: transfer
steps:
  first:
    kind: cmd
    command: {argv: [sh, -c, 'echo first >> calls && while test -f hold-first; do sleep 0.05; done && printf record-bytes > first.bin']}
    outputs:
      bytes: {kind: file, from: path, path: first.bin, mediaType: application/octet-stream}
  second:
    kind: cmd
    inputs:
      bytes: {ref: outputs.first.bytes}
    command: {argv: [sh, -c, 'echo second >> calls && cmp "$USEFUL_STEP_INPUTS/values/bytes" first.bin && while test ! -f gate; do sleep 0.05; done && test ! -f fail']}
"#,
    executable: false,
}];

const RECOVERY_TREE: &[TreeFile] = &[TreeFile {
    path: "workflow.yaml",
    bytes: br#"schemaVersion: 1
name: recovery
steps:
  first:
    kind: cmd
    command:
      argv:
        - sh
        - -c
        - |
          set -e
          echo first >> calls
          while test ! -f gate-first; do sleep 0.05; done
          printf record-a > a.bin
    outputs:
      bytes: {kind: file, from: path, path: a.bin, mediaType: application/octet-stream}
  second:
    kind: cmd
    inputs:
      bytes: {ref: outputs.first.bytes}
    command:
      argv:
        - sh
        - -c
        - |
          set -e
          printf record-a | cmp - "$USEFUL_STEP_INPUTS/values/bytes"
          echo second >> calls
          while test ! -f gate-second; do sleep 0.05; done
          printf record-b > b.bin
    outputs:
      bytes: {kind: file, from: path, path: b.bin, mediaType: application/octet-stream}
  third:
    kind: cmd
    inputs:
      bytes: {ref: outputs.second.bytes}
    command:
      argv:
        - sh
        - -c
        - |
          set -e
          printf record-b | cmp - "$USEFUL_STEP_INPUTS/values/bytes"
          echo third >> calls
          while test ! -f gate-third; do sleep 0.05; done
"#,
    executable: false,
}];

fn record_fixture(gateway: &RecordGateway) -> (Fixture, crate::telemetry::TestCapture) {
    record_fixture_with_files(gateway, RECORD_TREE)
}

fn record_fixture_with_files(
    gateway: &RecordGateway,
    files: &'static [TreeFile],
) -> (Fixture, crate::telemetry::TestCapture) {
    record_fixture_with_environment(gateway, files, &[])
}

fn record_fixture_with_environment(
    gateway: &RecordGateway,
    files: &'static [TreeFile],
    variables: &[(&str, &str)],
) -> (Fixture, crate::telemetry::TestCapture) {
    record_fixture_with_source_broker(gateway, files, variables, fixture_source_broker)
}

fn record_fixture_with_source_broker(
    gateway: &RecordGateway,
    files: &'static [TreeFile],
    variables: &[(&str, &str)],
    broker: impl FnOnce(&Path) -> Arc<dyn SourceCredentialBroker>,
) -> (Fixture, crate::telemetry::TestCapture) {
    let (recorder, capture) = crate::telemetry::test_recorder("rbt_fixture");
    let mut fixture = fixture_sourced(
        TREE_DIGEST,
        "exited",
        "null",
        variables,
        Some(recorder),
        |deps| {
            tuned(super::command::SHORT_COMMAND_BOUND)(deps).with_record_broker(Arc::new(
                super::HttpRecordBroker::for_test(&gateway.endpoint, "rbt_fixture"),
            ))
        },
        broker,
        OfferedTree {
            files,
            useful: |_| built_useful(),
        },
    );
    let tree = fixture.offer.execution_spec.workflow_tree.as_mut().unwrap();
    tree.digest = validated_digest(&built_useful(), files);
    tree.bindings = json!({});
    tree.resolution = json!({});
    tree.stop_before = None;
    (fixture, capture)
}

use crate::service::test_support::tree_fixture::{RecordFault, RecordGateway};

async fn start_record_tree(fixture: &mut Fixture) -> PathBuf {
    let workspace = accept_record_tree(fixture).await;
    start_offered(&mut fixture.manager, &fixture.offer).spawn();
    workspace
}

async fn accept_record_tree(fixture: &mut Fixture) -> PathBuf {
    assert_eq!(
        prepare_offered(&mut fixture.manager, &fixture.offer).await,
        None
    );
    accepted_roots(&fixture.manager).0
}

fn runner_logged(workspace: &Path, step: &str) -> bool {
    fs::read_to_string(workspace.join("calls"))
        .unwrap_or_default()
        .contains(step)
}

// Keep the second step running until
// Cloud has the first step's bytes, including across a lost commit acknowledgement.
// Delivery follows the attempt's start and each step's finish, so `first` is held until the
// start's record is kept: a fault then meets that record alone, and a retry repeats it.
#[tokio::test]
async fn record_delivery_follows_progress_and_retries_without_rerunning_steps() {
    let mut baseline = None;
    for fault in [
        RecordFault::None,
        RecordFault::DropStored { reconnect: true },
        RecordFault::Close(2),
    ] {
        let lost = matches!(fault, RecordFault::DropStored { .. });
        let gateway = RecordGateway::new(fault);
        let (mut fixture, _) = record_fixture(&gateway);
        let workspace = accept_record_tree(&mut fixture).await;
        fs::write(workspace.join("hold-first"), b"").unwrap();
        start_offered(&mut fixture.manager, &fixture.offer).spawn();
        wait_for_record_condition(|| {
            let state = gateway.state.lock().unwrap();
            state.kept_manifest().is_some() && (!lost || state.repeated_store())
        })
        .await;
        fs::remove_file(workspace.join("hold-first")).unwrap();
        let initial = kept_checkpoint(&gateway, b"record-bytes", "first").await;
        wait_for_record_condition(|| runner_logged(&workspace, "second")).await;
        assert_eq!(logged_lines(&workspace, "calls"), ["first", "second"]);
        let calls = fs::File::open(workspace.join("calls")).unwrap();
        fs::write(workspace.join("gate"), b"").unwrap();
        let reports = finished_reports(&mut fixture.manager).await;
        let finished = finished_exit(&reports).clone();
        let steps: Vec<_> = reported_steps(&reports)
            .into_iter()
            .filter(|s| s["state"] == "succeeded")
            .collect();
        let observed = (finished, steps, terminal_count(&reports));
        if let Some(expected) = &baseline {
            assert_eq!(&observed, expected);
        } else {
            baseline = Some(observed);
        }
        assert_eq!(
            std::io::read_to_string(calls)
                .unwrap()
                .lines()
                .collect::<Vec<_>>(),
            ["first", "second"]
        );
        let state = gateway.state.lock().unwrap();
        let (last, manifest) = state.kept_manifest().unwrap();
        assert!(last > initial);
        let run = manifest["entries"]
            .as_array()
            .unwrap()
            .iter()
            .find(|file| file["path"] == "run.json")
            .unwrap();
        let run: Value =
            serde_json::from_slice(&state.objects[run["sha256"].as_str().unwrap()]).unwrap();
        assert_eq!(run["state"], "exited");
        assert!(!state.duplicate_put && !state.requested_held);
    }
}

// A permanent refusal ends delivery while execution finishes normally.
#[tokio::test]
async fn record_delivery_refusals_end_requests_and_reach_the_run_event() {
    for (status, reason) in [(409, "assignment_fenced"), (404, "routes_unavailable")] {
        let gateway = RecordGateway::new(RecordFault::Status(status));
        let (mut fixture, capture) = record_fixture(&gateway);
        let workspace = start_record_tree(&mut fixture).await;
        crate::service::test_support::with_watchdog(async {
            while gateway.state.lock().unwrap().requests.is_empty() {
                crate::service::Sleeper::sleep(
                    &crate::service::TokioSleeper,
                    Duration::from_millis(10),
                )
                .await;
            }
        })
        .await
        .expect("record Gateway answered");
        fs::write(workspace.join("gate"), b"").unwrap();
        finished_exit(&finished_reports(&mut fixture.manager).await);
        assert_eq!(gateway.state.lock().unwrap().requests.len(), 1);
        assert_eq!(
            capture.event("runner.run")["um.run.record_delivery"],
            reason
        );
    }
}

// A slow commit cannot hold up the second step.
#[tokio::test]
async fn record_delivery_slow_store_does_not_hold_steps() {
    let (release, wait) = std::sync::mpsc::channel();
    let gateway = RecordGateway::new(RecordFault::HoldCommit(wait));
    let (mut fixture, _) = record_fixture(&gateway);
    let workspace = start_record_tree(&mut fixture).await;
    crate::service::test_support::with_watchdog(async {
        while !fs::read_to_string(workspace.join("calls"))
            .unwrap_or_default()
            .contains("second")
            || gateway.state.lock().unwrap().kept_manifest().is_none()
        {
            crate::service::Sleeper::sleep(
                &crate::service::TokioSleeper,
                Duration::from_millis(10),
            )
            .await;
        }
    })
    .await
    .unwrap();
    fs::write(workspace.join("gate"), b"").unwrap();
    release.send(()).unwrap();
    finished_exit(&finished_reports(&mut fixture.manager).await);
}

// The engine publishes a run by renaming its sibling staging root.
#[tokio::test]
async fn record_delivery_waits_for_the_published_run_directory() {
    let runs = tempfile::tempdir().unwrap();
    let staging = runs.path().join(".run-staging");
    fs::create_dir(&staging).unwrap();
    assert!(super::resume_loop::locate(runs.path()).await.is_none());
    let published = runs.path().join("run_01k0z6r1w8f4jy2m7q9v3x5abc");
    fs::rename(staging, &published).unwrap();
    assert_eq!(
        super::resume_loop::locate(runs.path()).await,
        Some(published)
    );
}

async fn wait_for_record_condition(mut reached: impl FnMut() -> bool) {
    crate::service::test_support::with_watchdog(async {
        while !reached() {
            crate::service::Sleeper::sleep(
                &crate::service::TokioSleeper,
                Duration::from_millis(10),
            )
            .await;
        }
    })
    .await
    .unwrap();
}

// Even a failed step's exited record precedes its terminal report.
#[tokio::test]
async fn final_record_delivery_precedes_the_failed_runs_report() {
    let (release, wait) = std::sync::mpsc::channel();
    let gateway = RecordGateway::new(RecordFault::HoldRunState("exited", wait));
    let (mut fixture, capture) = record_fixture(&gateway);
    let workspace = start_record_tree(&mut fixture).await;
    fs::write(workspace.join("fail"), b"").unwrap();
    fs::write(workspace.join("gate"), b"").unwrap();
    wait_for_record_condition(|| {
        gateway.state.lock().unwrap().kept_run_state().as_deref() == Some("exited")
    })
    .await;
    let pending = queued_assignment_reports(&mut fixture.manager, &fixture.offer.assignment_id);
    assert_eq!(terminal_count(&pending), 0);
    release.send(()).unwrap();
    let reports = finished_reports(&mut fixture.manager).await;
    assert!(matches!(
        reports.last(),
        Some(ExecutionReport::TreeFinished { .. })
    ));
    assert!(
        reported_steps(&reports)
            .iter()
            .any(|s| s["state"] == "failed")
    );
    assert_eq!(
        capture.event("runner.run")["um.run.record_delivery"],
        "stored"
    );
}

// Shutdown leaves a live record for a continuation.
#[tokio::test]
async fn final_record_delivery_on_shutdown_keeps_the_running_record() {
    let gateway = RecordGateway::new(RecordFault::None);
    let (mut fixture, capture) = record_fixture(&gateway);
    let workspace = start_record_tree(&mut fixture).await;
    wait_for_record_condition(|| {
        fs::read_to_string(workspace.join("calls"))
            .unwrap_or_default()
            .contains("second")
    })
    .await;
    fixture.manager.begin_shutdown().unwrap();
    let reports = finished_reports(&mut fixture.manager).await;
    assert!(matches!(
        reports.last(),
        Some(ExecutionReport::Interrupted { .. })
    ));
    assert_eq!(
        gateway.state.lock().unwrap().kept_run_state().as_deref(),
        Some("running")
    );
    assert_eq!(
        capture.event("runner.run")["um.run.record_delivery"],
        "stored"
    );
}

// Stopping the assignment cancels a silent request before its transport timeout.
#[tokio::test]
async fn final_record_delivery_stops_on_a_cloud_stop() {
    let (_release, wait) = std::sync::mpsc::channel();
    let gateway = RecordGateway::new(RecordFault::NeverAnswer(Arc::new(Mutex::new(wait))));
    let (mut fixture, _capture) = record_fixture(&gateway);
    let _workspace = start_record_tree(&mut fixture).await;
    wait_for_record_condition(|| !gateway.state.lock().unwrap().requests.is_empty()).await;
    stop_held_assignment(&mut fixture);
    crate::service::test_support::with_bound(
        Duration::from_secs(3),
        wait_for_assignment_settled(&mut fixture.manager, &fixture.offer.assignment_id),
    )
    .await
    .unwrap();
    let reports = queued_assignment_reports(&mut fixture.manager, &fixture.offer.assignment_id);
    assert_eq!(terminal_count(&reports), 0);
    wait_for_record_condition(|| gateway.state.lock().unwrap().disconnected).await;
}

#[tokio::test]
async fn final_record_delivery_waits_for_a_silent_cloud_to_recover() {
    let (release, wait) = std::sync::mpsc::channel();
    let gateway = RecordGateway::new(RecordFault::NeverAnswer(Arc::new(Mutex::new(wait))));
    let (mut fixture, capture) = record_fixture(&gateway);
    let workspace = start_record_tree(&mut fixture).await;
    wait_for_record_condition(|| !gateway.state.lock().unwrap().requests.is_empty()).await;
    fs::write(workspace.join("gate"), b"").unwrap();
    let premature = crate::service::test_support::with_bound(
        Duration::from_secs(2),
        finished_reports(&mut fixture.manager),
    )
    .await;
    assert!(
        premature.is_err(),
        "the run reported an outcome before Cloud had its record"
    );
    assert!(gateway.state.lock().unwrap().kept_manifest().is_none());
    gateway.state.lock().unwrap().set_fault(RecordFault::None);
    release.send(()).unwrap();
    let reports = finished_reports(&mut fixture.manager).await;
    finished_exit(&reports);
    assert_eq!(
        gateway.state.lock().unwrap().kept_run_state().as_deref(),
        Some("exited")
    );
    assert_eq!(
        capture.event("runner.run")["um.run.record_delivery"],
        "stored"
    );
}

/// Wait for the committed record through `producer`: its state shows the step succeeded and
/// its manifest lists the step's file bytes. Delivery follows a step's finish and not the next
/// step's start, so the record may show the consumer pending, starting or running, and no
/// later record follows until the consumer's gate opens.
async fn kept_checkpoint(gateway: &RecordGateway, payload: &[u8], producer: &str) -> u64 {
    let mut checkpoint = None;
    wait_for_record_condition(|| {
        let state = gateway.state.lock().unwrap();
        let Some((sequence, manifest)) = state.kept_manifest() else {
            return false;
        };
        let entries = manifest["entries"].as_array().unwrap();
        let file_bytes = |file: &Value| state.objects.get(file["sha256"].as_str()?);
        let has_payload = entries
            .iter()
            .filter_map(file_bytes)
            .any(|bytes| bytes == payload);
        if has_payload && state.kept_step_succeeded(producer) {
            checkpoint = Some(sequence);
        }
        checkpoint.is_some()
    })
    .await;
    checkpoint.unwrap()
}

async fn start_recovery(gateway: &RecordGateway) -> (Fixture, PathBuf, u64) {
    let (mut fixture, _) = record_fixture_with_files(gateway, RECOVERY_TREE);
    let workspace = start_record_tree(&mut fixture).await;
    // The attempt's start is one delivery and each step's finish one more. Holding `first`
    // until the start's record is kept leaves its finish the only delivery outstanding.
    wait_for_record_condition(|| gateway.state.lock().unwrap().kept_manifest().is_some()).await;
    fs::write(workspace.join("gate-first"), b"").unwrap();
    let first = kept_checkpoint(gateway, b"record-a", "first").await;
    (fixture, workspace, first)
}

async fn lose_recovery_runner(fixture: &mut Fixture) {
    stop_held_assignment(fixture);
    wait_for_assignment_settled(&mut fixture.manager, &fixture.offer.assignment_id).await;
}

async fn recovery_command(command: &mut tokio::process::Command) -> Value {
    let output = crate::service::test_support::with_watchdog(
        command.arg("--json").kill_on_drop(true).output(),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(output.status.success(), "{output:?}");
    serde_json::from_slice(&output.stdout).unwrap()
}

async fn recover_on_clean_host(gateway: &RecordGateway, run: &str, sequence: u64, calls: &[&str]) {
    use std::os::unix::fs::OpenOptionsExt as _;

    let temporary = tempfile::tempdir().unwrap();
    let host = temporary.path();
    fs::set_permissions(host, fs::Permissions::from_mode(0o700)).unwrap();
    let home = host.join("home");
    let root = host.join("execution");
    fs::create_dir(&root).unwrap();
    let record = host.join("download");
    let credentials = host.join("credentials.json");
    let api = gateway.api_url();
    let issuer = "http://auth.fixture.example/";
    let audience = "https://api.fixture.example";
    let client = "fixture-public-client";
    serde_json::to_writer(fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&credentials).unwrap(), &json!({
        "schemaVersion": 1, "credentials": [{
            "deployment": {"apiUrl": api, "issuer": issuer, "audience": audience, "clientId": client},
            "accessToken": "fixture-access", "refreshToken": "fixture-refresh", "expiresAt": "2999-01-01T00:00:00Z"
        }]
    })).unwrap();
    let cli = || {
        let mut cmd = tokio::process::Command::new(built_useful());
        cmd.current_dir(host)
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap())
            .env("HOME", host)
            .env("USER", "operator")
            .env("USEFUL_HOME", &home)
            .args(["workflow", "run"]);
        if let Some(bundle) = std::env::var_os("SSL_CERT_FILE") {
            cmd.env("SSL_CERT_FILE", bundle);
        }
        cmd
    };
    let downloaded = recovery_command(
        cli()
            .args([
                "record",
                "download",
                run,
                "--org",
                "acme",
                "--allow-insecure-http",
                "--output",
            ])
            .arg(&record)
            .env("USEFUL_CREDENTIALS_FILE", credentials)
            .env("USEFUL_API_URL", api)
            .env("USEFUL_AUTH_ISSUER", issuer)
            .env("USEFUL_AUTH_AUDIENCE", audience)
            .env("USEFUL_AUTH_CLIENT_ID", client),
    )
    .await;
    assert_eq!(downloaded["sequence"], sequence);
    let id = downloaded["engineRunId"].as_str().unwrap();
    let restored = recovery_command(cli().args(["record", "restore"]).arg(record)).await;
    assert_eq!(restored["run"], id);
    for step in calls {
        fs::write(root.join(format!("gate-{step}")), b"").unwrap();
    }
    let resumed = recovery_command(cli().args(["resume", id, "--execution-root"]).arg(&root)).await;
    assert_eq!(resumed["attemptNumber"], 2, "{resumed}");
    assert_eq!(logged_lines(&root, "calls"), calls);
}

// The replacement starts with the staged tree and bindings that preparation downloaded.
async fn restore_recovery_record(
    gateway: &RecordGateway,
    private: &Path,
    tree: &WorkflowTreeV1RunnerProjection,
) -> Result<PathBuf, &'static str> {
    let layout = super::TreeLayout::under(private);
    fs::create_dir(&layout.tree).unwrap();
    fs::create_dir(&layout.home).unwrap();
    for file in RECOVERY_TREE {
        fs::write(layout.tree.join(file.path), file.bytes).unwrap();
    }
    fs::write(
        &layout.bindings,
        serde_json::to_vec(&tree.bindings).unwrap(),
    )
    .unwrap();
    let command = super::UsefulCommand {
        executable: built_useful(),
        environment: crate::agent_login::CommandEnvironment::process(EnvironmentSnapshot::new([
            ("PATH", std::env::var_os("PATH").unwrap()),
            ("HOME", private.to_owned().into_os_string()),
        ])),
        step_credentials: None,
        step_view_roots: Vec::new(),
        home: layout.home,
        log: super::RunLog::new(layout.log.clone()),
        activity: super::activity_logging_to(&layout.log),
        fence: super::CommandFence::new(),
        sleeper: Arc::new(crate::service::TokioSleeper),
        bound: super::command::SHORT_COMMAND_BOUND,
        disk_gate: None,
        children_lock_path: None,
    };
    let delivery = super::Delivery::new(
        Arc::new(super::HttpRecordBroker::for_test(
            &gateway.endpoint,
            "replacement",
        )),
        super::Scope::new("replacement", "attempt-b"),
        layout.record_files,
    );
    let cancellation =
        super::CancellationPolicy::new(super::CancellationSource::new(), Duration::ZERO);
    super::record_restore::restore(Some(&delivery), &command, private, tree, &cancellation).await
}

#[tokio::test]
async fn handover_record_restores_the_kept_run_under_its_definition() {
    let gateway = RecordGateway::new(RecordFault::None);
    let (mut prior, _, _) = start_recovery(&gateway).await;
    lose_recovery_runner(&mut prior).await;
    let tree = prior.offer.execution_spec.workflow_tree.as_ref().unwrap();
    let record = gateway.state.lock().unwrap().kept_json("run.json").unwrap();
    gateway
        .state
        .lock()
        .unwrap()
        .set_fault(RecordFault::Close(1));
    let replacement = tempfile::tempdir().unwrap();
    let directory = restore_recovery_record(&gateway, replacement.path(), tree)
        .await
        .unwrap();
    let home = replacement.path().join("home");
    let definition = home
        .join("workflows")
        .join(record["definition"].as_str().unwrap());
    let id = record["id"].as_str().unwrap();
    assert_eq!(directory, definition.join("runs").join(id));
    let revision = record["revision"].as_u64().unwrap();
    assert!(
        definition
            .join("revisions")
            .join(revision.to_string())
            .join(super::RESOLUTION_FILE)
            .is_file()
    );
    let shown = recovery_command(
        tokio::process::Command::new(built_useful())
            .args(["workflow", "run", "show", id])
            .env("USEFUL_HOME", &home),
    )
    .await;
    assert_eq!(shown["record"]["state"], record["state"]);
    assert_eq!(
        shown["attempts"].as_array().unwrap().len() as u64,
        record["attempts"].as_u64().unwrap()
    );
}

#[tokio::test]
async fn handover_record_failures_leave_the_replacement_without_a_run() {
    let gateway = RecordGateway::new(RecordFault::None);
    let (mut prior, _, _) = start_recovery(&gateway).await;
    lose_recovery_runner(&mut prior).await;
    let tree = prior.offer.execution_spec.workflow_tree.as_ref().unwrap();
    for reason in [
        "record_absent",
        "record_gone",
        "assignment_fenced",
        "record_definition_mismatch",
        "record_altered",
    ] {
        let mut offered = tree.clone();
        {
            let mut state = gateway.state.lock().unwrap();
            let fault = match reason {
                "assignment_fenced" => RecordFault::Status(409),
                "record_definition_mismatch" => {
                    offered.digest = TREE_DIGEST.into();
                    RecordFault::None
                }
                "record_altered" => {
                    let bytes = state
                        .objects
                        .values_mut()
                        .find(|bytes| bytes.as_slice() == b"record-a")
                        .unwrap();
                    bytes[0] ^= 1;
                    RecordFault::None
                }
                reason => RecordFault::Answer(
                    json!({"schemaVersion":1,"outcome":"refused","reason":reason}),
                ),
            };
            state.set_fault(fault);
        }
        let replacement = tempfile::tempdir().unwrap();
        assert_eq!(
            restore_recovery_record(&gateway, replacement.path(), &offered).await,
            Err(reason)
        );
        assert!(!replacement.path().join("home/workflows").exists());
        assert!(!replacement.path().join("home/runs").exists());
    }
}

// SC-CLOUDRECORD-1
#[tokio::test]
async fn recovery_catches_up_after_a_reconnect() {
    let gateway = RecordGateway::new(RecordFault::None);
    let (mut fixture, workspace, first) = start_recovery(&gateway).await;
    gateway
        .state
        .lock()
        .unwrap()
        .set_fault(RecordFault::Close(2));
    fs::write(workspace.join("gate-second"), b"").unwrap();
    let second = kept_checkpoint(&gateway, b"record-b", "second").await;
    assert!(second > first);
    assert_eq!(gateway.state.lock().unwrap().closed_requests, 2);
    wait_for_record_condition(|| runner_logged(&workspace, "third")).await;
    // The clean host is this machine, where a continuation would find and stop the runner's
    // `third`. Another host sees none of the runner's processes, so the runner ends first.
    lose_recovery_runner(&mut fixture).await;
    recover_on_clean_host(&gateway, &fixture.offer.run_id, second, &["third"]).await;
    assert_eq!(
        logged_lines(&workspace, "calls"),
        ["first", "second", "third"]
    );
}

// SC-CLOUDRECORD-2
#[tokio::test]
async fn recovery_keeps_the_last_complete_record_when_the_runner_is_lost() {
    let gateway = RecordGateway::new(RecordFault::None);
    let (mut fixture, workspace, first) = start_recovery(&gateway).await;
    gateway
        .state
        .lock()
        .unwrap()
        .set_fault(RecordFault::Close(usize::MAX));
    fs::write(workspace.join("gate-second"), b"").unwrap();
    wait_for_record_condition(|| runner_logged(&workspace, "third")).await;
    wait_for_record_condition(|| gateway.state.lock().unwrap().closed_requests > 0).await;
    lose_recovery_runner(&mut fixture).await;
    assert_eq!(
        gateway.state.lock().unwrap().kept_manifest().unwrap().0,
        first
    );
    recover_on_clean_host(&gateway, &fixture.offer.run_id, first, &["second", "third"]).await;
}

// SC-CLOUDRECORD-3, SC-CLOUDRECORD-4
#[tokio::test]
async fn recovery_after_a_lost_answer_needs_no_runner() {
    for reconnect in [false, true] {
        let gateway = RecordGateway::new(RecordFault::None);
        let (mut fixture, workspace, _) = start_recovery(&gateway).await;
        gateway
            .state
            .lock()
            .unwrap()
            .set_fault(RecordFault::DropStored { reconnect });
        fs::write(workspace.join("gate-second"), b"").unwrap();
        let second = kept_checkpoint(&gateway, b"record-b", "second").await;
        if reconnect {
            wait_for_record_condition(|| gateway.state.lock().unwrap().repeated_store()).await;
        }
        {
            let state = gateway.state.lock().unwrap();
            let body = state
                .dropped_store
                .as_ref()
                .expect("the stored answer was lost");
            assert_eq!(state.answered_store.as_ref() == Some(body), reconnect);
            let commit: Value = serde_json::from_slice(body).unwrap();
            assert_eq!(commit["sequence"], second);
            let (sequence, manifest) = state.kept_manifest().unwrap();
            assert_eq!(sequence, second);
            let digest = commit["manifest"]["sha256"].as_str().unwrap();
            assert_eq!(
                serde_json::from_slice::<Value>(&state.objects[digest]).unwrap(),
                manifest
            );
        }
        lose_recovery_runner(&mut fixture).await;
        if !reconnect {
            recover_on_clean_host(&gateway, &fixture.offer.run_id, second, &["third"]).await;
        }
    }
}

#[test]
fn tree_broker_requests_follow_the_serving_target() {
    use super::download::{HttpTreeBroker, TreeBroker, TreeRequest};
    use crate::service::run_inputs::PreparationDeadline;
    crate::runner_http::test_server::assert_promoted_bearer(
        |target| HttpTreeBroker::new(target, "boot"),
        |broker| {
            let deadline = PreparationDeadline::from_wire(
                "1970-01-01T00:01:00Z",
                time::OffsetDateTime::UNIX_EPOCH,
                useful_support::monotonic_now(),
            )
            .unwrap();
            let _ = broker.capabilities(
                TreeRequest {
                    assignment_id: "assignment",
                    execution_spec_id: "spec",
                    digest: "digest",
                },
                &["workflow.yaml"],
                &CaptureCancellation::default(),
                deadline,
            );
        },
    );
}

const HANDOVER_STAGES: &[TreeFile] = &[
    TreeFile {
        path: "workflow.yaml",
        bytes: br#"schemaVersion: 1
name: staged
environmentPassthrough: [SHARED]
outcomes: [landed, failed]
steps:
  design:
    kind: workflow
    workflow: design.yaml
    on: {planned: build, failed: exit.failed}
  build:
    kind: workflow
    workflow: build.yaml
    inputs:
      revision: {ref: outputs.design.revision}
      path: {ref: outputs.design.path}
      branch: {ref: outputs.design.branch}
      pr: {ref: outputs.design.pr}
    on: {built: exit.landed, failed: {wait: repair, then: build}}
"#,
        executable: false,
    },
    TreeFile {
        path: "design.yaml",
        bytes: br#"schemaVersion: 1
environmentPassthrough: [SHARED]
outcomes: [planned, failed]
outcome: {from: outputs.plan.verdict, onFailure: failed}
steps:
  plan:
    kind: cmd
    workspace: new
    command:
      argv:
        - sh
        - -ec
        - |
          test ! -e undeclared
          echo design >> "$SHARED/calls"
          git -C "$SHARED/repository" rev-parse HEAD > revision
          printf plan.txt > path
          printf plan > branch
          printf https://example.test/pull/12 > pr
          printf planned > verdict
    outputs:
      revision: {kind: text, from: path, path: revision}
      path: {kind: text, from: path, path: path}
      branch: {kind: text, from: path, path: branch}
      pr: {kind: text, from: path, path: pr}
      verdict: {kind: text, from: path, path: verdict}
exports:
  revision: {ref: outputs.plan.revision}
  path: {ref: outputs.plan.path}
  branch: {ref: outputs.plan.branch}
  pr: {ref: outputs.plan.pr}
"#,
        executable: false,
    },
    TreeFile {
        path: "build.yaml",
        bytes: br#"schemaVersion: 1
environmentPassthrough: [SHARED]
inputs:
  revision: {kind: text}
  path: {kind: text}
  branch: {kind: text}
  pr: {kind: text}
outcomes: [built, failed]
outcome: {from: outputs.checkout.verdict, onFailure: failed}
steps:
  checkout:
    kind: cmd
    workspace: new
    inputs:
      revision: {ref: inputs.revision}
      path: {ref: inputs.path}
      branch: {ref: inputs.branch}
      pr: {ref: inputs.pr}
    command:
      argv:
        - sh
        - -ec
        - |
          test -z "$(ls -A)"
          values="$USEFUL_STEP_INPUTS/values"
          test "$(cat "$values/pr")" = https://example.test/pull/12
          echo build >> "$SHARED/calls"
          git init -q
          git fetch -q "$SHARED/repository" "$(cat "$values/branch")"
          test "$(git show "$(cat "$values/revision"):$(cat "$values/path")")" = approved
          printf built > verdict
    outputs:
      verdict: {kind: text, from: path, path: verdict}
"#,
        executable: false,
    },
];

fn handover_fixture(gateway: &RecordGateway, files: &'static [TreeFile], shared: &Path) -> Fixture {
    let (mut fixture, _) =
        record_fixture_with_environment(gateway, files, &[("SHARED", shared.to_str().unwrap())]);
    no_source_offer(&mut fixture);
    fixture
}

const HANDOVER_ROOT_BUILD: TreeFile = TreeFile {
    path: "build.yaml",
    bytes: br#"schemaVersion: 1
environmentPassthrough: [SHARED]
steps:
  build:
    kind: cmd
    command: {argv: [sh, -ec, 'test -f plan; echo build >> calls; while test -f "$SHARED/hold"; do sleep 0.05; done']}
"#,
    executable: false,
};

const HANDOVER_ROOT_STAGES: &[TreeFile] = &[
    TreeFile {
        path: "workflow.yaml",
        bytes: br#"schemaVersion: 1
name: staged
environmentPassthrough: [SHARED]
steps:
  design: {kind: workflow, workflow: design.yaml, on: {succeeded: build, failed: exit.failed}}
  build: {kind: workflow, workflow: build.yaml, on: {succeeded: exit.succeeded, failed: exit.failed}}
"#,
        executable: false,
    },
    TreeFile {
        path: "design.yaml",
        bytes: br#"schemaVersion: 1
steps:
  plan:
    kind: cmd
    command: {argv: [sh, -ec, 'echo design >> calls; touch plan']}
"#,
        executable: false,
    },
    HANDOVER_ROOT_BUILD,
];

async fn wait_for_root_build_checkpoint(gateway: &RecordGateway, workspace: &Path) {
    wait_for_record_condition(|| {
        runner_logged(workspace, "build")
            && gateway
                .state
                .lock()
                .unwrap()
                .kept_json("run.json")
                .is_some_and(|record| record["position"] == json!(["build"]))
    })
    .await;
}

// SC-HANDOVER-11
#[tokio::test]
async fn handover_reruns_root_stages_after_losing_the_runner_during_build() {
    let gateway = RecordGateway::new(RecordFault::None);
    let shared = tempfile::tempdir().unwrap();
    let hold = shared.path().join("hold");
    fs::write(&hold, b"").unwrap();
    let mut prior = handover_fixture(&gateway, HANDOVER_ROOT_STAGES, shared.path());
    let workspace = start_record_tree(&mut prior).await;
    wait_for_root_build_checkpoint(&gateway, &workspace).await;
    wait_for_reports(&mut prior.manager, |reports| {
        progress_resume_steps(reports)
            .iter()
            .any(|(_, steps)| steps.is_some())
    })
    .await;
    let prior_reports = queued_assignment_reports(&mut prior.manager, &prior.offer.assignment_id);
    assert_eq!(
        progress_resume_steps(&prior_reports)
            .into_iter()
            .find(|(_, steps)| steps.is_some()),
        Some((1, Some(vec!["design"])))
    );
    lose_recovery_runner(&mut prior).await;
    fs::remove_file(hold).unwrap();

    let mut replacement = handover_fixture(&gateway, HANDOVER_ROOT_STAGES, shared.path());
    replacement.offer = handover_of(&prior.offer, &[], "hn2");
    let workspace = accept_record_tree(&mut replacement).await;
    let calls = fs::File::create_new(workspace.join("calls")).unwrap();
    start_offered(&mut replacement.manager, &replacement.offer).spawn();
    let reports = finished_reports(&mut replacement.manager).await;
    let result = finished_payload(&reports, &replacement.offer);
    assert_eq!(result["outcome"]["outcome"], "succeeded", "{result}");
    assert_eq!(std::io::read_to_string(calls).unwrap(), "design\nbuild\n");
    let resume_steps = progress_resume_steps(&reports);
    assert!(resume_steps.iter().any(|(attempt, _)| *attempt == 2));
    for (attempt, from) in resume_steps {
        assert_eq!(from, (attempt >= 2).then(|| vec!["design"]));
    }
}

// SC-HANDOVER-3, SC-HANDOVER-9
#[tokio::test]
async fn handover_builds_with_the_design_exports_on_a_replacement_runner() {
    for reachable in [true, false] {
        let gateway = RecordGateway::new(RecordFault::None);
        let shared = tempfile::tempdir().unwrap();
        let repo = shared.path().join("repository");
        fs::create_dir(&repo).unwrap();
        run_fixture_git(&repo, &["init", "-q", "-b", "plan"]);
        fs::write(repo.join("plan.txt"), b"approved").unwrap();
        run_fixture_git(&repo, &["add", "."]);
        run_fixture_git(
            &repo,
            &[
                "-c",
                "user.name=design",
                "-c",
                "user.email=design@example.test",
                "commit",
                "-qm",
                "plan",
            ],
        );
        let mut prior = handover_fixture(&gateway, HANDOVER_STAGES, shared.path());
        prior
            .offer
            .execution_spec
            .workflow_tree
            .as_mut()
            .unwrap()
            .stop_before = Some("build".into());
        let workspace = start_record_tree(&mut prior).await;
        fs::write(workspace.join("undeclared"), b"private").unwrap();
        wait_for_record_condition(|| gateway.state.lock().unwrap().kept_step_succeeded("design"))
            .await;
        lose_recovery_runner(&mut prior).await;
        if !reachable {
            fs::rename(&repo, shared.path().join("offline")).unwrap();
        }

        let mut replacement = handover_fixture(&gateway, HANDOVER_STAGES, shared.path());
        replacement.offer = handover_of(&prior.offer, &["build"], "hn2");
        let workspace = start_record_tree(&mut replacement).await;
        // The deliberate stop before build travelled with A's record. Once B has
        // replaced it with its first record, lift that stop as a member would.
        wait_for_record_condition(|| {
            gateway
                .state
                .lock()
                .unwrap()
                .kept_json("run.json")
                .is_some_and(|record| record["attempts"] == 2 && record["state"] == "waiting")
        })
        .await;
        send_control(
            &mut replacement,
            CONTROL_ID,
            json!({"kind":"lift","wait":null,"before":"build"}),
        );
        if !reachable {
            wait_for_reports(&mut replacement.manager, |reports| {
                reports.iter().any(|report| {
                    matches!(report, ExecutionReport::TreeProgress { progress, .. }
                    if progress.wait.as_ref().is_some_and(|wait| wait.kind == "repair"))
                })
            })
            .await;
            // End the failed build at its repair wait to observe the assignment B retains.
            cancel_assignment(&mut replacement);
        }
        let reports = finished_reports(&mut replacement.manager).await;
        assert_eq!(
            chosen_outcome(&reports).as_deref(),
            Some(if reachable { "landed" } else { "canceled" }),
            "{reports:#?}"
        );
        assert_eq!(logged_lines(shared.path(), "calls"), ["design", "build"]);
        assert!(reported_steps(&reports).contains(&observed(json!([]), 2, "design", "inherited")));
        let resume_steps = progress_resume_steps(&reports);
        assert!(resume_steps.iter().any(|(attempt, _)| *attempt == 2));
        for (_, from) in resume_steps
            .into_iter()
            .filter(|(attempt, _)| *attempt == 2)
        {
            assert_eq!(from, Some(vec!["build"]));
        }
        assert_eq!(
            gateway.state.lock().unwrap().kept_run_state().as_deref(),
            Some("exited")
        );
        if !reachable {
            assert!(
                reported_steps(&reports)
                    .iter()
                    .any(|step| step["step"] == "checkout" && step["state"] == "failed")
            );
            assert_eq!(
                retention_reports(&settled_observations(&mut replacement.manager).await),
                [(
                    replacement.offer.assignment_id.clone(),
                    replacement.offer.attempt_id.clone(),
                    workspace.to_str().unwrap().to_owned(),
                )]
            );
        }
    }
}

const HANDOVER_CHECKOUT: &[TreeFile] = &[TreeFile {
    path: "workflow.yaml",
    bytes: br#"schemaVersion: 1
name: checkout
environmentPassthrough: [SHARED]
steps:
  checkout:
    kind: cmd
    workspace: new
    command: {argv: [sh, -ec, 'test ! -e file && echo checkout >> "$SHARED/calls" && printf base > file']}
  edit:
    kind: cmd
    dependsOn: [checkout]
    command: {argv: [sh, -ec, 'echo edit >> "$SHARED/calls" && printf edited >> file']}
  test:
    kind: cmd
    dependsOn: [edit]
    command: {argv: [sh, -ec, 'echo test >> "$SHARED/calls" && test "$(cat file)" = baseedited && test -f "$SHARED/ready" && printf passed > result']}
    outputs:
      result: {kind: text, from: path, path: result}
  notify:
    kind: cmd
    workspace: none
    inputs:
      result: {ref: outputs.test.result}
    command: {argv: [sh, -ec, 'test ! -e file && test "$(cat "$USEFUL_STEP_INPUTS/values/result")" = passed && echo notify >> "$SHARED/calls"']}
"#,
    executable: false,
}];

// SC-HANDOVER-4
#[tokio::test]
async fn handover_rebuilds_the_workspace_before_the_requested_step() {
    let gateway = RecordGateway::new(RecordFault::None);
    let shared = tempfile::tempdir().unwrap();
    let mut prior = handover_fixture(&gateway, HANDOVER_CHECKOUT, shared.path());
    let reports = execute(&mut prior).await;
    assert_eq!(
        finished_payload(&reports, &prior.offer)["outcome"]["outcome"],
        "failed"
    );
    fs::write(shared.path().join("ready"), b"").unwrap();
    let mut replacement = handover_fixture(&gateway, HANDOVER_CHECKOUT, shared.path());
    replacement.offer = handover_of(&prior.offer, &["test"], "hn2");
    let reports = execute(&mut replacement).await;
    assert_eq!(
        finished_payload(&reports, &replacement.offer)["outcome"]["outcome"],
        "succeeded",
        "{reports:#?}"
    );
    assert_eq!(
        logged_lines(shared.path(), "calls"),
        [
            "checkout", "edit", "test", "checkout", "edit", "test", "notify"
        ]
    );
    assert_eq!(
        gateway.state.lock().unwrap().kept_json("run.json").unwrap()["attempts"],
        2
    );
}

const HANDOVER_STEP_WORKSPACE: &[TreeFile] = &[TreeFile {
    path: "workflow.yaml",
    bytes: br#"schemaVersion: 1
name: restoredWorkspace
environmentPassthrough: [SHARED]
steps:
  prepare:
    kind: cmd
    workspace:
      type: new
      rebuild:
        environmentPassthrough: [SHARED]
        infrastructureExitCodes: [71]
        argv:
          - sh
          - -ec
          - |
            echo rebuild >> "$SHARED/calls"
            test -z "$(ls -A)"
            if test -f "$SHARED/rebuild-exit"; then
              printf partial > file
              exit "$(cat "$SHARED/rebuild-exit")"
            fi
            cp "$SHARED/saved" file
    command: {argv: [sh, -ec, 'echo prepare >> "$SHARED/calls"; test -z "$(ls -A)"; printf base > file']}
  lead:
    kind: cmd
    workspace: write
    dependsOn: [prepare]
    command: {argv: [sh, -ec, 'echo lead >> "$SHARED/calls"; printf edited >> file; cp file "$SHARED/saved"']}
  check:
    kind: cmd
    workspace: write
    dependsOn: [lead]
    command:
      argv:
        - sh
        - -ec
        - |
          touch "$SHARED/check-started"
          while test -f "$SHARED/hold"; do sleep 0.05; done
          echo check >> "$SHARED/calls"
          test -f "$SHARED/ready"
          test "$(cat file)" = baseedited
          printf checked >> file
"#,
    executable: false,
}];

async fn interrupt_step_workspace_handover(gateway: &RecordGateway, shared: &Path) -> Fixture {
    let mut prior = handover_fixture(gateway, HANDOVER_STEP_WORKSPACE, shared);
    interrupt_in_step_workspace(gateway, shared, &mut prior).await;
    prior
}

async fn interrupt_in_step_workspace(gateway: &RecordGateway, shared: &Path, prior: &mut Fixture) {
    let hold = shared.join("hold");
    fs::write(&hold, b"").unwrap();
    start_record_tree(prior).await;
    wait_for_record_condition(|| {
        shared.join("check-started").exists()
            && gateway.state.lock().unwrap().kept_step_succeeded("lead")
    })
    .await;
    lose_recovery_runner(prior).await;
    fs::remove_file(hold).unwrap();
}

async fn perform_workspace_handover(
    gateway: &RecordGateway,
    prior: &AssignmentOffer,
    shared: &Path,
    files: &'static [TreeFile],
    steps: &[&str],
) -> (Vec<ExecutionReport>, Value) {
    fs::write(shared.join("ready"), b"").unwrap();
    let mut replacement = handover_fixture(gateway, files, shared);
    replacement.offer = handover_of(prior, steps, "hn2");
    let reports = execute(&mut replacement).await;
    let result = finished_payload(&reports, &replacement.offer);
    (reports, result)
}

fn kept_workspace_rebuilds(gateway: &RecordGateway) -> Value {
    let state = gateway
        .state
        .lock()
        .unwrap()
        .kept_json("state.json")
        .unwrap();
    state["attempts"].as_array().unwrap().last().unwrap()["continuation"]["workspaceRebuilds"]
        .clone()
}

// SC-HANDOVER-22
#[tokio::test]
async fn handover_restores_a_declared_step_workspace() {
    let gateway = RecordGateway::new(RecordFault::None);
    let shared = tempfile::tempdir().unwrap();
    let prior = interrupt_step_workspace_handover(&gateway, shared.path()).await;
    let (reports, result) = perform_workspace_handover(
        &gateway,
        &prior.offer,
        shared.path(),
        HANDOVER_STEP_WORKSPACE,
        &["check"],
    )
    .await;
    assert_eq!(result["outcome"]["outcome"], "succeeded", "{result}");
    assert_eq!(
        logged_lines(shared.path(), "calls"),
        ["prepare", "lead", "rebuild", "check"]
    );
    let steps = reported_steps(&reports);
    for step in ["prepare", "lead"] {
        assert!(
            steps.contains(&observed(json!([]), 2, step, "inherited")),
            "{steps:?}"
        );
    }
    assert_eq!(
        kept_workspace_rebuilds(&gateway),
        json!([{ "step": "prepare", "outcome": "rebuilt" }])
    );
}

const HANDOVER_CHECKPOINTED_STAGES: &[TreeFile] = &[
    TreeFile {
        path: "workflow.yaml",
        bytes: br#"schemaVersion: 1
name: checkpointedStages
environmentPassthrough: [SHARED]
steps:
  setup: {kind: workflow, workflow: setup.yaml, on: {succeeded: design, failed: exit.failed}}
  design: {kind: workflow, workflow: design.yaml, on: {succeeded: exit.succeeded, failed: exit.failed}}
"#,
        executable: false,
    },
    TreeFile {
        path: "setup.yaml",
        bytes: br#"schemaVersion: 1
environmentPassthrough: [SHARED]
steps:
  prepare:
    kind: cmd
    workspace:
      type: new
      checkpoint:
        inputs: {point: {ref: workspace.point}}
        environmentPassthrough: [SHARED]
        argv:
          - sh
          - -ec
          - |
            point=$(cat "$USEFUL_STEP_INPUTS/values/point")
            cp plan "$SHARED/plan-$point"
            echo "$point" >> "$SHARED/checkpoint-points"
      rebuild:
        inputs: {point: {ref: workspace.point}}
        environmentPassthrough: [SHARED]
        argv:
          - sh
          - -ec
          - |
            point=$(cat "$USEFUL_STEP_INPUTS/values/point")
            echo "$point" >> "$SHARED/rebuild-points"
            test -z "$(ls -A)"
            cp "$SHARED/plan-$point" plan
    command: {argv: [sh, -ec, 'echo prepare >> "$SHARED/calls"; printf base > plan']}
"#,
        executable: false,
    },
    TreeFile {
        path: "design.yaml",
        bytes: br#"schemaVersion: 1
environmentPassthrough: [SHARED]
steps:
  draft:
    kind: cmd
    command: {argv: [sh, -ec, 'echo draft >> "$SHARED/calls"; printf drafted >> plan']}
  check:
    kind: cmd
    dependsOn: [draft]
    command:
      argv:
        - sh
        - -ec
        - |
          echo check >> "$SHARED/calls"
          touch "$SHARED/check-started"
          while test -f "$SHARED/hold"; do sleep 0.05; done
          test -f "$SHARED/ready"
          test "$(cat plan)" = basedrafted
"#,
        executable: false,
    },
];

// SC-HANDOVER-23
#[tokio::test]
async fn handover_restores_the_checkpointed_draft_on_a_replacement_runner() {
    let gateway = RecordGateway::new(RecordFault::None);
    let shared = tempfile::tempdir().unwrap();
    let shared = shared.path();
    let hold = shared.join("hold");
    fs::write(&hold, b"").unwrap();
    let mut prior = handover_fixture(&gateway, HANDOVER_CHECKPOINTED_STAGES, shared);
    start_record_tree(&mut prior).await;
    let mut kept_draft_point = None;
    wait_for_record_condition(|| {
        if !shared.join("check-started").exists() {
            return false;
        }
        let state = gateway.state.lock().unwrap();
        kept_draft_point = state
            .kept_json("children/design/000001/state.json")
            .and_then(|child| {
                child["attempts"][0]["progress"]["steps"]
                    .as_array()?
                    .iter()
                    .find(|step| step["id"] == "draft" && step["state"] == "succeeded")?["point"]
                    .as_str()
                    .map(str::to_owned)
            });
        kept_draft_point.is_some()
    })
    .await;
    lose_recovery_runner(&mut prior).await;
    fs::remove_file(hold).unwrap();

    let draft_point = kept_draft_point.unwrap();
    let checkpoints = logged_lines(shared, "checkpoint-points");
    assert_eq!(checkpoints.len(), 2, "{checkpoints:?}");
    assert_eq!(checkpoints[1], draft_point);
    let (reports, result) = perform_workspace_handover(
        &gateway,
        &prior.offer,
        shared,
        HANDOVER_CHECKPOINTED_STAGES,
        &[],
    )
    .await;
    assert_eq!(result["outcome"]["outcome"], "succeeded", "{result}");
    assert_eq!(
        logged_lines(shared, "rebuild-points"),
        [draft_point.as_str()]
    );
    assert_eq!(
        logged_lines(shared, "calls"),
        ["prepare", "draft", "check", "check"]
    );
    let steps = reported_steps(&reports);
    let design = json!([{ "step": "design", "ordinal": 1 }]);
    assert!(
        steps.contains(&observed(design.clone(), 2, "draft", "inherited")),
        "{steps:?}"
    );
    assert!(
        steps.contains(&observed(design, 2, "check", "succeeded")),
        "{steps:?}"
    );
    assert_eq!(
        kept_workspace_rebuilds(&gateway),
        json!([{ "stage": "setup", "step": "prepare", "outcome": "rebuilt", "point": draft_point }])
    );
    // The replacement resolves the creator's checkpoint from the restored record.
    let child = gateway
        .state
        .lock()
        .unwrap()
        .kept_json("children/design/000001/state.json")
        .unwrap();
    let check_point = child["attempts"][1]["progress"]["steps"]
        .as_array()
        .unwrap()
        .iter()
        .find(|step| step["id"] == "check")
        .unwrap()["point"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(
        logged_lines(shared, "checkpoint-points")[1..],
        [draft_point, check_point]
    );
}

#[tokio::test]
async fn handover_replays_after_a_step_workspace_rebuild_fails() {
    let gateway = RecordGateway::new(RecordFault::None);
    let shared = tempfile::tempdir().unwrap();
    let prior = interrupt_step_workspace_handover(&gateway, shared.path()).await;
    fs::write(shared.path().join("rebuild-exit"), b"1").unwrap();
    let (_, result) = perform_workspace_handover(
        &gateway,
        &prior.offer,
        shared.path(),
        HANDOVER_STEP_WORKSPACE,
        &["check"],
    )
    .await;
    assert_eq!(result["outcome"]["outcome"], "succeeded", "{result}");
    assert_eq!(
        logged_lines(shared.path(), "calls"),
        ["prepare", "lead", "rebuild", "prepare", "lead", "check"]
    );
    let rebuilds = kept_workspace_rebuilds(&gateway);
    let [rebuild] = rebuilds.as_array().unwrap().as_slice() else {
        panic!("one workspace rebuild: {rebuilds}");
    };
    assert_eq!(rebuild["step"], "prepare");
    assert_eq!(rebuild["outcome"], "replayed");
    assert_eq!(rebuild["failure"]["code"], "command_exit");
    assert_eq!(rebuild["failure"]["exitCode"], 1);
}

#[tokio::test]
async fn handover_refuses_a_step_workspace_rebuild_host_failure() {
    let gateway = RecordGateway::new(RecordFault::None);
    let shared = tempfile::tempdir().unwrap();
    let prior = interrupt_step_workspace_handover(&gateway, shared.path()).await;
    let attempts = gateway.state.lock().unwrap().kept_json("run.json").unwrap()["attempts"].clone();
    fs::write(shared.path().join("rebuild-exit"), b"71").unwrap();
    let (_, result) = perform_workspace_handover(
        &gateway,
        &prior.offer,
        shared.path(),
        HANDOVER_STEP_WORKSPACE,
        &["check"],
    )
    .await;
    assert_eq!(result["outcome"]["outcome"], "failed", "{result}");
    assert_eq!(
        result["diagnostic"]["stage"], "tree_run_handover_refused",
        "{result}"
    );
    assert_eq!(
        result["diagnostic"]["declineCause"], "continuation_workspace_rebuild_host_failed",
        "{result}"
    );
    assert_eq!(
        logged_lines(shared.path(), "calls"),
        ["prepare", "lead", "rebuild"]
    );
    assert_eq!(
        gateway.state.lock().unwrap().kept_json("run.json").unwrap()["attempts"],
        attempts
    );
}

const HANDOVER_CREDENTIAL_WORKSPACE: &[TreeFile] = &[TreeFile {
    path: "workflow.yaml",
    bytes: br#"schemaVersion: 1
name: credentialWorkspace
environmentPassthrough: [SHARED]
requires:
  integrations:
    github: {}
steps:
  prepare:
    kind: cmd
    workspace:
      type: new
      rebuild:
        environmentPassthrough: [SHARED]
        argv: [sh, -ec, 'printf "%s" "${GH_TOKEN-}" > "$SHARED/rebuild-token"; cp "$SHARED/saved" file']
    command: {argv: [sh, -ec, 'echo prepare >> "$SHARED/calls"; printf base > file']}
  lead:
    kind: cmd
    workspace: write
    dependsOn: [prepare]
    command: {argv: [sh, -ec, 'echo lead >> "$SHARED/calls"; printf edited >> file; cp file "$SHARED/saved"']}
  check:
    kind: cmd
    workspace: write
    dependsOn: [lead]
    command:
      argv:
        - sh
        - -ec
        - |
          touch "$SHARED/check-started"
          while test -f "$SHARED/hold"; do sleep 0.05; done
          echo check >> "$SHARED/calls"
          test "$(cat file)" = baseedited
"#,
    executable: false,
}];

fn issue_handover_workspace_github_token(
    fixture: &mut Fixture,
    shared: &Path,
    answer: crate::service::test_support::FakeGrantToken,
) -> crate::service::test_support::tree_fixture::IssuedGithubToken {
    let issued = issue_github_token(fixture, &[("SHARED", shared.to_str().unwrap())]);
    let github = || listed_row("github", "GH_TOKEN", "GH_TOKEN_FILE");
    issued.cloud.answer_credential_providers(Ok(vec![github()]));
    issued.cloud.answer_grant_providers(Ok(vec![github()]));
    issued
        .cloud
        .answer_grant_token(crate::control_protocol::AgentLoginProvider::Github, answer);
    issued
}

async fn interrupt_credential_workspace_handover(
    gateway: &RecordGateway,
    shared: &Path,
) -> AssignmentOffer {
    let mut prior = handover_fixture(gateway, HANDOVER_CREDENTIAL_WORKSPACE, shared);
    prior.offer.credential_mode = Some(crate::control_protocol::CredentialMode::Cloud);
    let _issued = issue_handover_workspace_github_token(
        &mut prior,
        shared,
        crate::service::test_support::FakeGrantToken::Issue(2),
    );
    interrupt_in_step_workspace(gateway, shared, &mut prior).await;
    prior.offer
}

#[tokio::test]
async fn handover_issues_a_github_credential_to_the_workspace_rebuild() {
    use crate::control_protocol::AgentLoginProvider;
    use crate::service::test_support::{FakeGrantToken, fake_grant_token};

    let gateway = RecordGateway::new(RecordFault::None);
    let shared = tempfile::tempdir().unwrap();
    let prior = interrupt_credential_workspace_handover(&gateway, shared.path()).await;
    let mut replacement = handover_fixture(&gateway, HANDOVER_CREDENTIAL_WORKSPACE, shared.path());
    replacement.offer = handover_of(&prior, &["check"], "hn2");
    let _issued = issue_handover_workspace_github_token(
        &mut replacement,
        shared.path(),
        FakeGrantToken::Issue(3),
    );
    let reports = execute(&mut replacement).await;
    let result = finished_payload(&reports, &replacement.offer);
    assert_eq!(result["outcome"]["outcome"], "succeeded", "{result}");
    assert_eq!(
        fs::read_to_string(shared.path().join("rebuild-token")).unwrap(),
        fake_grant_token(AgentLoginProvider::Github, 3)
    );
    assert_eq!(
        logged_lines(shared.path(), "calls"),
        ["prepare", "lead", "check"]
    );
    assert_eq!(
        kept_workspace_rebuilds(&gateway),
        json!([{ "step": "prepare", "outcome": "rebuilt" }])
    );
}

#[tokio::test]
async fn handover_refuses_a_workspace_rebuild_with_a_revoked_github_credential() {
    use crate::agent_login::cloud::{GrantTokenFailure, GrantTokenRefusal};
    use crate::service::test_support::FakeGrantToken;

    let gateway = RecordGateway::new(RecordFault::None);
    let shared = tempfile::tempdir().unwrap();
    let prior = interrupt_credential_workspace_handover(&gateway, shared.path()).await;
    let attempts = gateway.state.lock().unwrap().kept_json("run.json").unwrap()["attempts"].clone();
    let mut replacement = handover_fixture(&gateway, HANDOVER_CREDENTIAL_WORKSPACE, shared.path());
    replacement.offer = handover_of(&prior, &["check"], "hn2");
    let _issued = issue_handover_workspace_github_token(
        &mut replacement,
        shared.path(),
        FakeGrantToken::Fail(GrantTokenFailure::Refused(GrantTokenRefusal::Revoked)),
    );
    start_record_tree(&mut replacement).await;
    let marker = shared.path().join("rebuild-token");
    wait_for_reports(&mut replacement.manager, |reports| {
        marker.exists() || terminal_count(reports) != 0
    })
    .await;
    assert!(!marker.exists());
    let reports = finished_reports(&mut replacement.manager).await;
    let result = finished_payload(&reports, &replacement.offer);
    assert_eq!(result["outcome"]["outcome"], "failed", "{result}");
    assert_eq!(
        result["diagnostic"]["stage"], "tree_run_handover_refused",
        "{result}"
    );
    assert_eq!(
        result["diagnostic"]["declineCause"], "continuation_workspace_rebuild_credential_unmet",
        "{result}"
    );
    assert_eq!(
        gateway.state.lock().unwrap().kept_json("run.json").unwrap()["attempts"],
        attempts
    );
}

#[tokio::test]
async fn a_missing_retained_step_workspace_is_requeued_and_rebuilt_on_a_replacement() {
    let gateway = RecordGateway::new(RecordFault::None);
    let shared = tempfile::tempdir().unwrap();
    let mut prior = handover_fixture(&gateway, HANDOVER_STEP_WORKSPACE, shared.path());
    let workspace = retained_first_attempt(&mut prior).await;
    let record = gateway.state.lock().unwrap().kept_json("run.json").unwrap();
    let private = assignment_directory(&workspace, &prior.offer.assignment_id).join("private");
    let step_workspace = super::tree_home(&private)
        .join("workflows")
        .join(record["definition"].as_str().unwrap())
        .join("runs")
        .join(record["id"].as_str().unwrap())
        .join("workspaces/prepare");
    fs::remove_dir_all(step_workspace).unwrap();
    let offer = continuation_of(&prior.offer, BOOT, &workspace, &["check"], "cn1");
    let (decline, ready) =
        prepare_continued(&mut prior.manager, &offer, "eff_01k0z6r1w8f4jy2m7q9v3x5pc1").await;
    assert_eq!(
        decline,
        Some(
            AssignmentDecline::RunnerUnable(RunnerUnableReason::RetainedWorkspaceUnavailable)
                .diagnosed("workflow_tree_adoption", "retained_workspace_unavailable")
        )
    );
    assert!(!ready);

    let (_, result) = perform_workspace_handover(
        &gateway,
        &prior.offer,
        shared.path(),
        HANDOVER_STEP_WORKSPACE,
        &["check"],
    )
    .await;
    assert_eq!(result["outcome"]["outcome"], "succeeded", "{result}");
    assert_eq!(
        logged_lines(shared.path(), "calls"),
        ["prepare", "lead", "check", "rebuild", "check"]
    );
    assert_eq!(
        kept_workspace_rebuilds(&gateway),
        json!([{ "step": "prepare", "outcome": "rebuilt" }])
    );
}

const DIRTY_SHARED_ROOT_CONTINUATION: &[TreeFile] = &[TreeFile {
    path: "workflow.yaml",
    bytes: br#"schemaVersion: 1
name: build
environmentPassthrough: [SHARED]
steps:
  seed: {kind: cmd, command: {argv: [sh, -ec, 'printf baseline > plan.txt']}}
  build:
    kind: cmd
    dependsOn: [seed]
    command:
      argv:
        - sh
        - -ec
        - |
          test "$(cat plan.txt)" = baseline
          test ! -e partial.txt
          if test ! -f "$SHARED/ready"; then
            if test -f "$SHARED/dirty"; then touch partial.txt; fi
            exit 75
          fi
          touch "$SHARED/ran"
finalizers:
  approve: {kind: cmd, when: [failed], command: {argv: [sh, -ec, 'if test -f "$SHARED/dirty"; then printf approved > plan.txt; fi']}}
"#,
    executable: false,
}];

#[tokio::test]
async fn a_missing_shared_checkout_is_requeued_and_rebuilt_on_a_replacement() {
    let gateway = RecordGateway::new(RecordFault::None);
    let shared = tempfile::tempdir().unwrap();
    fs::write(shared.path().join("dirty"), b"").unwrap();
    let mut prior = handover_fixture(&gateway, DIRTY_SHARED_ROOT_CONTINUATION, shared.path());
    let workspace = retained_first_attempt(&mut prior).await;
    assert_eq!(fs::read(workspace.join("plan.txt")).unwrap(), b"approved");
    assert!(workspace.join("partial.txt").exists());
    fs::write(shared.path().join("ready"), b"").unwrap();
    let offer = continuation_of(&prior.offer, BOOT, &workspace, &["build"], "cn1");
    fs::rename(&workspace, shared.path().join("lost-checkout")).unwrap();
    let (decline, ready) =
        prepare_continued(&mut prior.manager, &offer, "eff_01k0z6r1w8f4jy2m7q9v3x5pc1").await;
    assert_eq!(
        decline,
        Some(
            AssignmentDecline::RunnerUnable(RunnerUnableReason::RetainedWorkspaceUnavailable)
                .diagnosed("workflow_tree_adoption", "retained_workspace_unavailable")
        )
    );
    assert!(!ready);
    assert!(!shared.path().join("ran").exists());

    let mut replacement = handover_fixture(&gateway, DIRTY_SHARED_ROOT_CONTINUATION, shared.path());
    replacement.offer = handover_of(&prior.offer, &["build"], "hn2");
    let reports = execute(&mut replacement).await;
    let result = finished_payload(&reports, &replacement.offer);
    assert_eq!(result["outcome"]["outcome"], "succeeded", "{result}");
    assert!(shared.path().join("ran").exists());
}

#[tokio::test]
async fn continuation_rebuilds_the_shared_root_at_selected_entry_keeps_a_matching_checkout() {
    let gateway = RecordGateway::new(RecordFault::None);
    let shared = tempfile::tempdir().unwrap();
    let mut fixture = handover_fixture(&gateway, DIRTY_SHARED_ROOT_CONTINUATION, shared.path());
    let workspace = retained_first_attempt(&mut fixture).await;
    assert_eq!(fs::read(workspace.join("plan.txt")).unwrap(), b"baseline");
    fs::write(shared.path().join("ready"), b"").unwrap();
    let offer = continuation_of(&fixture.offer, BOOT, &workspace, &["build"], "cn1");
    let reports = execute_continued(&mut fixture, &offer).await;
    let result = finished_payload(&reports, &offer);
    assert_eq!(result["outcome"]["outcome"], "succeeded", "{result}");
    assert!(shared.path().join("ran").exists());
}

const REPAIR_ENTRY_TREE: &[TreeFile] = &[
    TreeFile {
        path: "workflow.yaml",
        bytes: br#"schemaVersion: 1
name: repairEntry
environmentPassthrough: [SHARED]
outcomes: [landed, failed]
steps:
  build: {kind: workflow, workflow: build.yaml, on: {succeeded: exit.landed, failed: {wait: repair, runner: release, then: build}}}
"#,
        executable: false,
    },
    TreeFile {
        path: "build.yaml",
        bytes: br#"schemaVersion: 1
environmentPassthrough: [SHARED]
steps:
  seed:
    kind: cmd
    command: {argv: [sh, -ec, 'printf baseline > plan.txt']}
  build:
    kind: cmd
    dependsOn: [seed]
    command:
      argv:
        - sh
        - -ec
        - |
          pwd -P >> "$SHARED/roots"
          cat plan.txt >> "$SHARED/entries"
          if test -e partial.txt; then echo ' partial' >> "$SHARED/entries"; else echo >> "$SHARED/entries"; fi
          test "$(cat plan.txt)" = baseline
          test ! -e partial.txt
          test "$(git rev-parse HEAD)" = "$(cat "$SHARED/pin")"
          if test ! -f "$SHARED/ready"; then
            if test -f "$SHARED/dirty"; then touch partial.txt; fi
            exit 75
          fi
          touch "$SHARED/ran"
finalizers:
  approve: {kind: cmd, when: [failed], command: {argv: [sh, -ec, 'if test -f "$SHARED/dirty"; then printf approved > plan.txt; fi']}}
"#,
        executable: false,
    },
];

const KEPT_REPAIR_ENTRY_TREE: &[TreeFile] = &[
    TreeFile {
        path: "workflow.yaml",
        bytes: br#"schemaVersion: 1
name: keptRepairEntry
environmentPassthrough: [SHARED]
outcomes: [landed, failed]
steps:
  build: {kind: workflow, workflow: build.yaml, on: {succeeded: exit.landed, failed: {wait: repair, then: build}}}
"#,
        executable: false,
    },
    TreeFile {
        path: "build.yaml",
        bytes: br#"schemaVersion: 1
environmentPassthrough: [SHARED]
steps:
  seed:
    kind: cmd
    command: {argv: [sh, -ec, 'echo seed >> "$SHARED/calls"; printf baseline > plan.txt']}
  build:
    kind: cmd
    dependsOn: [seed]
    command:
      argv:
        - sh
        - -ec
        - |
          pwd -P >> "$SHARED/roots"
          cat plan.txt >> "$SHARED/entries"
          if test -e partial.txt; then echo ' partial' >> "$SHARED/entries"; else echo >> "$SHARED/entries"; fi
          if test -f "$SHARED/pin"; then
            test "$(git rev-parse HEAD)" = "$(cat "$SHARED/pin")"
            test "$(git config --local --get credential.useHttpPath)" = true
          fi
          if test ! -f "$SHARED/ready"; then
            if test -f "$SHARED/dirty"; then touch partial.txt; fi
            exit 75
          fi
finalizers:
  approve: {kind: cmd, when: [failed], command: {argv: [sh, -ec, 'if test -f "$SHARED/dirty"; then printf approved > plan.txt; fi']}}
"#,
        executable: false,
    },
];

#[tokio::test]
async fn kept_repair_wait_retry_preserves_the_failed_child_checkout() {
    use crate::control_protocol::CredentialMode;

    for (dirty, sourced, mode) in [
        (true, true, None),
        (false, true, None),
        (true, true, Some(CredentialMode::Host)),
        (true, false, Some(CredentialMode::Cloud)),
        (false, false, Some(CredentialMode::Cloud)),
        (true, true, Some(CredentialMode::Cloud)),
    ] {
        let variant = format!("dirty={dirty}, sourced={sourced}, mode={mode:?}");
        let gateway = RecordGateway::new(RecordFault::None);
        let shared = tempfile::tempdir().unwrap();
        let environment = [("SHARED", shared.path().to_str().unwrap())];
        if dirty {
            fs::write(shared.path().join("dirty"), b"").unwrap();
        }
        let mut broker = None;
        let (mut fixture, capture) = record_fixture_with_source_broker(
            &gateway,
            KEPT_REPAIR_ENTRY_TREE,
            &environment,
            |source| {
                let github = Arc::new(GitHubSourceBroker::new(source));
                broker = Some(Arc::clone(&github));
                github
            },
        );
        if sourced {
            let pin = run_fixture_git(&fixture.source, &["rev-parse", "HEAD"]);
            fs::write(shared.path().join("pin"), pin).unwrap();
        } else {
            no_source_offer(&mut fixture);
        }
        fixture.offer.credential_mode = mode;
        let issued = issue_github_token(&mut fixture, &environment);
        issued.cloud.answer_credential_providers(Ok(Vec::new()));
        let workspace = start_record_tree(&mut fixture).await;
        let workspace_path = workspace.canonicalize().unwrap();
        let offer = fixture.offer.clone();
        wait_for_assignment_reports(&mut fixture.manager, &offer.assignment_id, |reports| {
            reported_state(reports, "waiting") || terminal_count(reports) != 0
        })
        .await;
        let reports = queued_assignment_reports(&mut fixture.manager, &offer.assignment_id);
        if terminal_count(&reports) != 0 {
            let reports =
                finished_assignment_reports(&mut fixture.manager, &offer.assignment_id).await;
            let run = capture.event("runner.run");
            panic!("{variant}: assignment stopped before waiting: {reports:#?}\n{run:#?}");
        }
        let wait = reported_waits(&reports, &offer).pop().unwrap().0;
        assert_eq!(wait["kind"], "repair");
        assert!(wait["release"].is_null());
        let run = waiting_activity(&mut fixture).paths().directory.unwrap();
        assert_no_local_workspace_baseline(&run);
        assert_eq!(
            fs::read_to_string(workspace.join("plan.txt")).unwrap(),
            if dirty { "approved" } else { "baseline" }
        );
        assert_eq!(workspace.join("partial.txt").exists(), dirty);
        assert_eq!(logged_lines(shared.path(), "calls"), ["seed"]);

        if sourced {
            run_fixture_git(
                &fixture.source,
                &[
                    "commit",
                    "--quiet",
                    "--allow-empty",
                    "-m",
                    "new source head",
                ],
            );
        }
        fs::write(shared.path().join("ready"), b"").unwrap();
        send_nested_repair_retry(&mut fixture.manager, &offer, &wait);
        wait_for_assignment_reports(&mut fixture.manager, &offer.assignment_id, |reports| {
            terminal_count(reports) != 0 || !control_applications(reports).is_empty()
        })
        .await;
        let reports = queued_assignment_reports(&mut fixture.manager, &offer.assignment_id);
        let entries = logged_lines(shared.path(), "entries");
        let expected = [
            "baseline",
            if dirty {
                "approved partial"
            } else {
                "baseline"
            },
        ];
        let run = if entries != expected && terminal_count(&reports) != 0 {
            finished_assignment_reports(&mut fixture.manager, &offer.assignment_id).await;
            Some(capture.event("runner.run"))
        } else {
            None
        };
        assert_eq!(
            entries, expected,
            "{variant}: reports {reports:#?}, telemetry {run:#?}"
        );
        assert_eq!(
            logged_lines(shared.path(), "roots"),
            [workspace_path.to_str().unwrap(); 2],
            "{variant}"
        );
        let reports = finished_assignment_reports(&mut fixture.manager, &offer.assignment_id).await;
        assert_nested_repair_landed(&reports);
        assert_eq!(
            broker.unwrap().issued_workflow_git.load(Ordering::SeqCst),
            0,
            "{variant}"
        );
        assert_eq!(logged_lines(shared.path(), "calls"), ["seed"], "{variant}");
    }
}

#[tokio::test]
async fn kept_host_wait_retry_preserves_the_failed_child_checkout() {
    const HOST_ENTRY_TREE: &[TreeFile] = &[
        TreeFile {
            path: "workflow.yaml",
            bytes: br#"schemaVersion: 1
name: keptHostEntry
environmentPassthrough: [SHARED]
requires: {check: {argv: ["false"]}}
outcomes: [landed, failed]
steps:
  build:
    kind: workflow
    workflow: build.yaml
    on:
      built: exit.landed
      failed: exit.failed
      host_failed: {wait: host, then: build, limit: 2, else: exit.failed}
"#,
            executable: false,
        },
        TreeFile {
            path: "build.yaml",
            bytes: br#"schemaVersion: 1
environmentPassthrough: [SHARED]
outcomes: [built, failed, host_failed]
outcome: {from: outputs.work.verdict, onFailure: failed, onInfrastructure: host_failed}
steps:
  work:
    kind: cmd
    infrastructureExitCodes: [71]
    command:
      argv:
        - sh
        - -ec
        - |
          if test -e partial; then echo present; else echo absent; fi >> "$SHARED/entries"
          if test ! -e "$SHARED/ready"; then
            touch partial
            exit 71
          fi
          printf built > verdict.txt
    outputs:
      verdict: {kind: text, from: path, path: verdict.txt}
"#,
            executable: false,
        },
    ];

    let gateway = RecordGateway::new(RecordFault::None);
    let shared = tempfile::tempdir().unwrap();
    let environment = [("SHARED", shared.path().to_str().unwrap())];
    let (mut fixture, _) = record_fixture_with_environment(&gateway, HOST_ENTRY_TREE, &environment);
    no_source_offer(&mut fixture);
    let workspace = start_record_tree(&mut fixture).await;
    let offer = fixture.offer.clone();
    wait_for_assignment_reports(&mut fixture.manager, &offer.assignment_id, |reports| {
        reported_state(reports, "waiting") || terminal_count(reports) != 0
    })
    .await;
    let reports = queued_assignment_reports(&mut fixture.manager, &offer.assignment_id);
    assert_eq!(terminal_count(&reports), 0, "{reports:#?}");
    let wait = reported_waits(&reports, &offer).pop().unwrap().0;
    assert_eq!(wait["kind"], "host");
    assert!(wait["release"].is_null());
    assert!(workspace.join("partial").is_file());
    assert_eq!(logged_lines(shared.path(), "entries"), ["absent"]);

    fs::write(shared.path().join("ready"), b"").unwrap();
    let control = run_control_for(
        &offer,
        CONTROL_ID,
        json!({"kind": "retry", "wait": {"kind": "host", "since": wait["since"]}}),
    );
    fixture.manager.handle_run_control(control).unwrap();
    let reports = finished_assignment_reports(&mut fixture.manager, &offer.assignment_id).await;
    assert_eq!(
        logged_lines(shared.path(), "entries"),
        ["absent", "present"]
    );
    assert_eq!(
        control_applications(&reports),
        [applied(CONTROL_ID, "succeeded")]
    );
    assert_eq!(terminal_count(&reports), 1, "{reports:#?}");
    assert_eq!(chosen_outcome(&reports).as_deref(), Some("landed"));
}

/// Restarting a stage through a route or after a verdict keeps its live checkout.
#[tokio::test]
async fn kept_wait_retry_preserves_the_checkout_when_restarting_a_stage() {
    const ROUTED_ROOT: &[u8] = br#"schemaVersion: 1
name: keptStageEntry
environmentPassthrough: [SHARED]
outcomes: [landed, failed]
steps:
  design:
    kind: workflow
    workflow: design.yaml
    on: {succeeded: build, failed: exit.failed, host_failed: exit.failed}
  build:
    kind: workflow
    workflow: build.yaml
    on: {succeeded: exit.landed, failed: {wait: repair, then: design}}
"#;
    const ROUTED_BUILD: &[u8] = br#"schemaVersion: 1
environmentPassthrough: [SHARED]
steps:
  work: {kind: cmd, command: {argv: [sh, -ec, 'touch partial; test -e "$SHARED/ready"']}}
"#;
    const VERDICT_ROOT: &[u8] = br#"schemaVersion: 1
name: keptStageEntry
environmentPassthrough: [SHARED]
requires: {check: {argv: ["false"]}}
outcomes: [landed, failed]
steps:
  design:
    kind: workflow
    workflow: design.yaml
    on:
      succeeded: exit.landed
      failed: {wait: repair, then: design}
      host_failed: {wait: host, then: design, limit: 2, else: exit.failed}
"#;
    const DESIGN: &[u8] = br#"schemaVersion: 1
environmentPassthrough: [SHARED]
outcomes: [succeeded, failed, host_failed]
outcome: {from: outputs.plan.verdict, onFailure: failed, onInfrastructure: host_failed}
steps:
  plan:
    kind: cmd
    command:
      argv:
        - sh
        - -ec
        - |
          if test -e partial; then echo present; else echo absent; fi >> "$SHARED/entries"
          if test -e "$SHARED/verdict" && test ! -e "$SHARED/ready"; then
            touch partial
            cat "$SHARED/verdict" > verdict.txt
          else
            printf succeeded > verdict.txt
          fi
    outputs:
      verdict: {kind: text, from: path, path: verdict.txt}
"#;
    const DESIGN_FILE: TreeFile = TreeFile {
        path: "design.yaml",
        bytes: DESIGN,
        executable: false,
    };
    const ROUTED: &[TreeFile] = &[
        TreeFile {
            path: "workflow.yaml",
            bytes: ROUTED_ROOT,
            executable: false,
        },
        DESIGN_FILE,
        TreeFile {
            path: "build.yaml",
            bytes: ROUTED_BUILD,
            executable: false,
        },
    ];
    const VERDICT: &[TreeFile] = &[
        TreeFile {
            path: "workflow.yaml",
            bytes: VERDICT_ROOT,
            executable: false,
        },
        DESIGN_FILE,
    ];

    for (tree, kind, verdict) in [
        (ROUTED, "repair", None),
        (VERDICT, "repair", Some("failed")),
        (VERDICT, "host", Some("host_failed")),
    ] {
        let variant = format!("{kind} wait, verdict {verdict:?}");
        let gateway = RecordGateway::new(RecordFault::None);
        let shared = tempfile::tempdir().unwrap();
        if let Some(verdict) = verdict {
            fs::write(shared.path().join("verdict"), verdict).unwrap();
        }
        let environment = [("SHARED", shared.path().to_str().unwrap())];
        let (mut fixture, _) = record_fixture_with_environment(&gateway, tree, &environment);
        no_source_offer(&mut fixture);
        let workspace = start_record_tree(&mut fixture).await;
        let offer = fixture.offer.clone();
        wait_for_assignment_reports(&mut fixture.manager, &offer.assignment_id, |reports| {
            reported_state(reports, "waiting") || terminal_count(reports) != 0
        })
        .await;
        let reports = queued_assignment_reports(&mut fixture.manager, &offer.assignment_id);
        assert_eq!(terminal_count(&reports), 0, "{variant}: {reports:#?}");
        let wait = reported_waits(&reports, &offer).pop().unwrap().0;
        assert_eq!(wait["kind"], kind, "{variant}");
        assert!(workspace.join("partial").is_file(), "{variant}");
        assert_eq!(logged_lines(shared.path(), "entries"), ["absent"]);

        fs::write(shared.path().join("ready"), b"").unwrap();
        let control = run_control_for(
            &offer,
            CONTROL_ID,
            json!({"kind": "retry", "wait": {"kind": kind, "since": wait["since"]}}),
        );
        fixture.manager.handle_run_control(control).unwrap();
        let reports = finished_assignment_reports(&mut fixture.manager, &offer.assignment_id).await;
        assert_eq!(
            logged_lines(shared.path(), "entries"),
            ["absent", "present"],
            "{variant}"
        );
        assert_eq!(
            control_applications(&reports),
            [applied(CONTROL_ID, "succeeded")],
            "{variant}"
        );
        assert_eq!(terminal_count(&reports), 1, "{variant}: {reports:#?}");
        assert_eq!(
            chosen_outcome(&reports).as_deref(),
            Some("landed"),
            "{variant}"
        );
    }
}

#[tokio::test]
async fn reacquiring_an_external_wait_keeps_live_edits_and_declines_a_lost_checkout() {
    const TREE: &[TreeFile] = &[
        TreeFile { path: "workflow.yaml", executable: false, bytes: br#"schemaVersion: 1
name: releaseEntry
outcomes: [done, failed]
steps:
  prepare:
    kind: workflow
    workflow: prepare.yaml
    on:
      succeeded:
        wait: external
        runner: release
        then: finish
        rule: {source: cloud, event: run.ended, where: 'event.runId == "run_01k0z6r1w8f4jy2m7q9v3x5abt" and event.outcome == "ok"'}
      failed: exit.failed
  finish: {kind: workflow, workflow: finish.yaml, on: {succeeded: exit.done, failed: exit.failed}}
"# },
        TreeFile { path: "prepare.yaml", executable: false, bytes: b"schemaVersion: 1\nsteps:\n  write: {kind: cmd, command: {argv: [touch, required]}}\n" },
        TreeFile { path: "finish.yaml", executable: false, bytes: b"schemaVersion: 1\nsteps:\n  check: {kind: cmd, workspace: read, command: {argv: [test, -f, required]}}\n" },
    ];
    let gateway = RecordGateway::new(RecordFault::None);
    let (mut fixture, _) = record_fixture_with_files(&gateway, TREE);
    no_source_offer(&mut fixture);
    let (root, _) = released_workspace(&mut fixture, json!({"resumesFrom": "prepare"})).await;
    let private = assignment_directory(&root, &fixture.offer.assignment_id).join("private");
    let home = super::tree_home(&private);
    fs::remove_file(root.join("required")).unwrap();
    assert_eq!(
        super::retained_workspace_on_disk(&home, &root, &[]),
        useful_execution::RetainedWorkspace::Ready
    );
    fs::rename(&root, root.with_file_name("lost-workspace")).unwrap();
    let offer = continuation_of(&fixture.offer, BOOT, &root, &[], "cn1");
    assert_eq!(
        start_other(&mut fixture, &offer, '6').await,
        Some(
            AssignmentDecline::RunnerUnable(RunnerUnableReason::RetainedWorkspaceUnavailable)
                .diagnosed("workflow_tree_adoption", "retained_workspace_unavailable")
        )
    );
}

#[tokio::test]
async fn repair_wait_reuses_the_checkout_edited_on_the_retaining_boot() {
    const TREE: &[TreeFile] = &[
        TreeFile { path: "workflow.yaml", executable: false, bytes: br#"schemaVersion: 1
name: liveRepair
outcomes: [landed, failed]
steps:
  build: {kind: workflow, workflow: build.yaml, on: {succeeded: exit.landed, failed: {wait: repair, runner: release, then: build}}}
"# },
        TreeFile { path: "build.yaml", executable: false, bytes: br#"schemaVersion: 1
steps:
  seed: {kind: cmd, command: {argv: [sh, -ec, 'printf initial > plan']}}
  check: {kind: cmd, dependsOn: [seed], command: {argv: [sh, -ec, 'test "$(cat plan)" = repaired']}}
"# },
    ];
    let gateway = RecordGateway::new(RecordFault::None);
    let (mut fixture, _) = record_fixture_with_files(&gateway, TREE);
    no_source_offer(&mut fixture);
    let (root, wait) = released_workspace(&mut fixture, json!({"resumesFrom": "build"})).await;
    assert_eq!(fs::read_to_string(root.join("plan")).unwrap(), "initial");
    fs::write(root.join("plan"), "repaired").unwrap();
    let offer = continuation_of(&fixture.offer, BOOT, &root, &[], "cn1");
    assert_eq!(start_other(&mut fixture, &offer, '6').await, None);
    wait_for_assignment_reports(&mut fixture.manager, &offer.assignment_id, |reports| {
        reported_state(reports, "waiting") || terminal_count(reports) != 0
    })
    .await;
    send_nested_repair_retry(&mut fixture.manager, &offer, &wait);
    let reports = finished_assignment_reports(&mut fixture.manager, &offer.assignment_id).await;
    assert_nested_repair_landed(&reports);
}

#[tokio::test]
async fn native_continuation_keeps_a_sibling_checkout_after_losing_the_outer_workspace() {
    use std::os::unix::fs::DirBuilderExt as _;

    const TREE: &[TreeFile] = &[
        TreeFile { path: "workflow.yaml", executable: false, bytes: br#"schemaVersion: 1
name: retainedSibling
environmentPassthrough: [SHARED]
outcomes: [landed, failed]
steps:
  prepare: {kind: workflow, workflow: prepare.yaml, on: {succeeded: work, failed: exit.failed}}
  work: {kind: workflow, workflow: work.yaml, on: {succeeded: exit.landed, failed: {wait: repair, runner: release, then: work}}}
"# },
        TreeFile { path: "prepare.yaml", executable: false, bytes: br#"schemaVersion: 1
environmentPassthrough: [SHARED]
steps:
  seed: {kind: cmd, workspace: new, command: {argv: [sh, -ec, 'pwd -P >> "$SHARED/checkout"; echo initial > state']}}
"# },
        TreeFile { path: "work.yaml", executable: false, bytes: br#"schemaVersion: 1
environmentPassthrough: [SHARED]
steps:
  read: {kind: cmd, command: {argv: [sh, -ec, 'cat state >> "$SHARED/entries"; test -f "$SHARED/ready"']}}
"# },
    ];
    #[derive(Clone, Copy, Eq, PartialEq)]
    enum Case {
        Unsourced,
        Sourced,
        MissingSelected,
        UnknownStep,
        ReboundToSymlink,
        ReplacedAfterStop,
    }
    for case in [
        Case::Unsourced,
        Case::Sourced,
        Case::MissingSelected,
        Case::UnknownStep,
        Case::ReboundToSymlink,
        Case::ReplacedAfterStop,
    ] {
        let sourced = case == Case::Sourced;
        let gateway = RecordGateway::new(RecordFault::None);
        let shared = tempfile::tempdir().unwrap();
        let environment = [("SHARED", shared.path().to_str().unwrap())];
        let (mut fixture, _) =
            record_fixture_with_source_broker(&gateway, TREE, &environment, |source| {
                Arc::new(GitHubSourceBroker::new(source))
            });
        let auth = if sourced {
            Some(issue_github_token(&mut fixture, &environment))
        } else {
            no_source_offer(&mut fixture);
            None
        };
        if let Some(auth) = &auth {
            auth.cloud.answer_credential_providers(Ok(Vec::new()));
        }
        let (outer, wait) =
            released_workspace(&mut fixture, json!({"resumesFrom": "prepare"})).await;
        let steps: &[&str] = if case == Case::UnknownStep {
            &["unknown"]
        } else {
            &[]
        };
        let mut offer = continuation_of(&fixture.offer, BOOT, &outer, steps, "cn1");
        let paths = logged_lines(shared.path(), "checkout");
        let selected = Path::new(&paths[0]);
        fs::write(selected.join("state"), b"operator repair\n").unwrap();
        fs::rename(&outer, shared.path().join("retired-outer")).unwrap();
        if case == Case::MissingSelected {
            fs::rename(selected, shared.path().join("retired-named")).unwrap();
        }
        if case == Case::ReboundToSymlink {
            std::os::unix::fs::symlink(shared.path().join("retired-outer"), &outer).unwrap();
        }
        let decline = start_other(&mut fixture, &offer, '6').await;
        if case == Case::ReboundToSymlink {
            assert_eq!(
                decline.unwrap().protocol_type_and_reason(),
                AssignmentDecline::RunnerUnable(RunnerUnableReason::OwnershipUnproven)
                    .protocol_type_and_reason()
            );
            assert!(fs::symlink_metadata(&outer).unwrap().is_symlink());
            assert_eq!(
                fs::read(selected.join("state")).unwrap(),
                b"operator repair\n"
            );
            continue;
        }
        if matches!(case, Case::MissingSelected | Case::UnknownStep) {
            assert_eq!(
                decline,
                Some(
                    AssignmentDecline::RunnerUnable(
                        RunnerUnableReason::RetainedWorkspaceUnavailable
                    )
                    .diagnosed("workflow_tree_adoption", "retained_workspace_unavailable")
                )
            );
            assert!(!outer.exists());
            continue;
        }
        assert_eq!(decline, None, "sourced={sourced}");
        if sourced {
            assert_eq!(
                run_fixture_git(&outer, &["rev-parse", "HEAD"]),
                run_fixture_git(&fixture.source, &["rev-parse", "HEAD"])
            );
        }
        wait_for_assignment_reports(&mut fixture.manager, &offer.assignment_id, |reports| {
            reported_state(reports, "waiting") || terminal_count(reports) != 0
        })
        .await;
        if matches!(case, Case::Unsourced | Case::ReplacedAfterStop) {
            fixture.offer.clone_from(&offer);
            stop_held_assignment(&mut fixture);
            wait_for_assignment_settled(&mut fixture.manager, &offer.assignment_id).await;
            let retained = settled_observations(&mut fixture.manager).await;
            assert!(
                retention_reports(&retained)
                    .iter()
                    .any(|(id, _, path)| id == &offer.assignment_id && Path::new(path) == outer)
            );
            acknowledge_retention(&mut fixture.manager);
            offer = continuation_of(&offer, BOOT, &outer, &[], "cn2");
            if case == Case::ReplacedAfterStop {
                fs::remove_dir(&outer).unwrap();
                fs::DirBuilder::new().mode(0o700).create(&outer).unwrap();
                fs::write(outer.join("keep"), b"unrelated").unwrap();
                assert_eq!(
                    start_other(&mut fixture, &offer, '7').await,
                    Some(
                        AssignmentDecline::RunnerUnable(
                            RunnerUnableReason::RetainedWorkspaceUnavailable
                        )
                        .diagnosed("workflow_tree_adoption", "retained_workspace_unavailable")
                    )
                );
                assert_eq!(fs::read(outer.join("keep")).unwrap(), b"unrelated");
                assert_eq!(
                    fs::read(selected.join("state")).unwrap(),
                    b"operator repair\n"
                );
                continue;
            }
            assert_eq!(
                start_other(&mut fixture, &offer, '7').await,
                None,
                "re-adopt runner-created anchor after promised retention"
            );
            wait_for_assignment_reports(&mut fixture.manager, &offer.assignment_id, |reports| {
                reported_state(reports, "waiting") || terminal_count(reports) != 0
            })
            .await;
        }
        fs::write(shared.path().join("ready"), b"").unwrap();
        send_nested_repair_retry(&mut fixture.manager, &offer, &wait);
        let reports = finished_assignment_reports(&mut fixture.manager, &offer.assignment_id).await;
        assert_eq!(
            chosen_outcome(&reports).as_deref(),
            Some("landed"),
            "{reports:#?}"
        );
        assert_eq!(
            logged_lines(shared.path(), "entries"),
            ["initial", "operator repair"]
        );
        assert_eq!(logged_lines(shared.path(), "checkout"), paths);
    }
}

#[tokio::test]
async fn repair_wait_requeues_when_the_retained_checkout_is_missing() {
    use crate::control_protocol::CredentialMode;

    for mode in [
        None,
        Some(CredentialMode::Host),
        Some(CredentialMode::Cloud),
    ] {
        retry_released_repair_wait(mode, true).await;
    }
}

#[tokio::test]
async fn repair_wait_prefers_the_retaining_boot_for_a_matching_checkout() {
    retry_released_repair_wait(None, false).await;
}

async fn retry_released_repair_wait(
    mode: Option<crate::control_protocol::CredentialMode>,
    dirty: bool,
) {
    let gateway = RecordGateway::new(RecordFault::None);
    let shared = tempfile::tempdir().unwrap();
    let environment = [("SHARED", shared.path().to_str().unwrap())];
    if dirty {
        fs::write(shared.path().join("dirty"), b"").unwrap();
    }
    let (mut fixture, _) =
        record_fixture_with_source_broker(&gateway, REPAIR_ENTRY_TREE, &environment, |source| {
            Arc::new(GitHubSourceBroker::new(source))
        });
    fixture.offer.credential_mode = mode;
    let issued = issue_github_token(&mut fixture, &environment);
    issued.cloud.answer_credential_providers(Ok(Vec::new()));
    let pin = run_fixture_git(&fixture.source, &["rev-parse", "HEAD"]);
    fs::write(shared.path().join("pin"), pin).unwrap();

    let (workspace, wait) = released_workspace(&mut fixture, json!({"resumesFrom": "build"})).await;
    let workspace_path = workspace.canonicalize().unwrap();
    assert_eq!(wait["kind"], "repair");
    assert_eq!(logged_lines(shared.path(), "entries"), ["baseline"]);
    assert_eq!(
        fs::read_to_string(workspace.join("plan.txt")).unwrap(),
        if dirty { "approved" } else { "baseline" }
    );
    assert_eq!(workspace.join("partial.txt").exists(), dirty);
    let private = assignment_directory(&workspace, &fixture.offer.assignment_id).join("private");
    let home = super::tree_home(&private);
    let definition = super::command::only_entry(&home.join("workflows")).unwrap();
    let run = super::command::only_entry(&definition.join("runs")).unwrap();
    assert_no_local_workspace_baseline(&run);

    let offer = continuation_of(&fixture.offer, BOOT, &workspace, &[], "cn1");
    let lost = shared.path().join("lost-checkout");
    if dirty {
        fs::rename(&workspace, &lost).unwrap();
    }
    let decline = start_other(&mut fixture, &offer, '6').await;
    let expected = dirty.then(|| {
        AssignmentDecline::RunnerUnable(RunnerUnableReason::RetainedWorkspaceUnavailable)
            .diagnosed("workflow_tree_adoption", "retained_workspace_unavailable")
    });
    assert_eq!(decline, expected, "dirty={dirty}, mode={mode:?}");
    let mut replacement;
    let replacement_login;
    let (placement, offer, retry_root) = if dirty {
        assert!(lost.join("partial.txt").exists());
        fs::remove_file(shared.path().join("dirty")).unwrap();
        (replacement, _) =
            record_fixture_with_source_broker(&gateway, REPAIR_ENTRY_TREE, &environment, |_| {
                Arc::new(GitHubSourceBroker::new(&fixture.source))
            });
        replacement.offer = handover_of(&fixture.offer, &[], "hn2");
        replacement_login = issue_github_token(&mut replacement, &environment);
        replacement_login
            .cloud
            .answer_credential_providers(Ok(Vec::new()));
        let replacement_root = start_record_tree(&mut replacement)
            .await
            .canonicalize()
            .unwrap();
        assert_ne!(replacement_root, workspace_path);
        let offer = replacement.offer.clone();
        (&mut replacement, offer, replacement_root)
    } else {
        (&mut fixture, offer, workspace_path.clone())
    };
    wait_for_assignment_reports(&mut placement.manager, &offer.assignment_id, |reports| {
        reported_state(reports, "waiting") || terminal_count(reports) != 0
    })
    .await;
    assert!(!shared.path().join("ran").exists());
    let reports = queued_assignment_reports(&mut placement.manager, &offer.assignment_id);
    assert_eq!(terminal_count(&reports), 0, "mode={mode:?}: {reports:#?}");
    let held = reported_waits(&reports, &offer).pop().unwrap().0;
    assert_eq!(held["since"], wait["since"]);
    let run = waiting_activity(placement).paths().directory.unwrap();
    assert_no_local_workspace_baseline(&run);
    fs::write(shared.path().join("ready"), b"").unwrap();
    send_nested_repair_retry(&mut placement.manager, &offer, &wait);
    let reports = finished_assignment_reports(&mut placement.manager, &offer.assignment_id).await;
    assert_nested_repair_landed(&reports);
    assert!(shared.path().join("ran").exists());
    assert_eq!(
        logged_lines(shared.path(), "entries"),
        ["baseline", "baseline"],
        "mode={mode:?}"
    );
    assert_eq!(
        logged_lines(shared.path(), "roots"),
        [
            workspace_path.to_str().unwrap(),
            retry_root.to_str().unwrap()
        ]
    );
}

fn assert_no_local_workspace_baseline(run: &Path) {
    let private = run.join(".private");
    assert!(private.is_dir(), "{private:?}");
    for name in ["workspace-sources", "workspace-baseline"] {
        assert!(
            !private.join(name).exists(),
            "unexpected {name} in {private:?}"
        );
    }
}

// SC-HANDOVER-5
#[tokio::test]
async fn handover_reruns_the_steps_that_used_the_execution_root() {
    let gateway = RecordGateway::new(RecordFault::None);
    let (mut prior, _, _) = start_recovery(&gateway).await;
    lose_recovery_runner(&mut prior).await;
    let (mut replacement, _) = record_fixture_with_files(&gateway, RECOVERY_TREE);
    replacement.offer = handover_of(&prior.offer, &["second"], "hn2");
    // Both runners' source brokers serve the same pinned commit.
    run_fixture_git(
        &replacement.source,
        &["fetch", prior.source.to_str().unwrap(), "HEAD"],
    );
    run_fixture_git(&replacement.source, &["reset", "--hard", "FETCH_HEAD"]);
    let workspace = accept_record_tree(&mut replacement).await;
    for step in ["first", "second", "third"] {
        fs::write(workspace.join(format!("gate-{step}")), b"").unwrap();
    }
    // The runner removes the workspace when the attempt succeeds.
    let calls = fs::File::create_new(workspace.join("calls")).unwrap();
    start_offered(&mut replacement.manager, &replacement.offer).spawn();
    let reports = finished_reports(&mut replacement.manager).await;
    let result = finished_payload(&reports, &replacement.offer);
    assert_eq!(result["outcome"]["outcome"], "succeeded", "{result}");
    assert_ne!(result["diagnostic"]["stage"], "tree_run_handover_refused");
    assert_eq!(
        std::io::read_to_string(calls).unwrap(),
        "first\nsecond\nthird\n"
    );
}
