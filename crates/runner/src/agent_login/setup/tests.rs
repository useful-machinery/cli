use std::ffi::OsString;
use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

use futures_util::FutureExt as _;

use super::*;
use crate::agent_login::check::LoginCheckOutcome;
use crate::agent_login::cloud::{CredentialPick, CredentialPickSource};
use crate::agent_login::readiness::readiness_path;
use crate::service::{FakeAgentLoginCloud, FakeLoginCheck, with_watchdog};
use crate::telemetry::{TestCapture, test_recorder};

/// The boot, the run and the assignment an admission's setup is made for.
const BOOT: &str = "rbt_01k0z6r1w8f4jy2m7q9v3x5abe";
const RUN: &str = "run_01k0z6r1w8f4jy2m7q9v3x5abc";
const ASSIGNMENT: &str = "asn_01k0z6r1w8f4jy2m7q9v3x5abc";

fn now() -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(1_794_450_000).unwrap()
}

/// Setup for a service with a temporary home and state directory.
struct Fixture {
    root: tempfile::TempDir,
    cloud: Arc<FakeAgentLoginCloud>,
    check: Arc<FakeLoginCheck>,
    setup: Arc<AgentLoginSetup>,
    capture: TestCapture,
    /// Seconds the setup's clock reads after `now()`.
    clock: Arc<AtomicI64>,
    /// The credential mode the setup goes by, which has learned nothing
    /// until a test teaches it.
    mode: Arc<CredentialModeCell>,
}

impl Fixture {
    fn new() -> Self {
        Self::with_environment([])
    }

    fn with_environment(variables: impl IntoIterator<Item = (&'static str, &'static str)>) -> Self {
        let root = tempfile::tempdir().unwrap();
        for directory in ["home", "state"] {
            fs::create_dir(root.path().join(directory)).unwrap();
        }
        let state = root.path().join("state");
        fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
        let cloud = FakeAgentLoginCloud::new();
        let check = FakeLoginCheck::new();
        let (recorder, capture) = test_recorder("rbt_01k0z6r1w8f4jy2m7q9v3x5abc");
        let clock = Arc::new(AtomicI64::new(0));
        let elapsed = Arc::clone(&clock);
        let home = OsString::from(root.path().join("home"));
        let environment = ServiceEnvironment::from_variables(
            std::iter::once((OsString::from("HOME"), home)).chain(
                variables
                    .into_iter()
                    .map(|(name, value)| (name.into(), value.into())),
            ),
        );
        let mode = Arc::new(CredentialModeCell::default());
        let setup = Arc::new(AgentLoginSetup::new(
            SetupDependencies::new(
                Arc::clone(&cloud) as Arc<dyn AgentLoginCloud>,
                Arc::clone(&check) as Arc<dyn LoginCheck>,
                environment,
                &state.join("runner-state.json"),
                Arc::clone(&recorder),
            )
            .with_credential_mode(Arc::clone(&mode)),
            move || now() + time::Duration::seconds(elapsed.load(Ordering::SeqCst)),
        ));
        Self {
            root,
            cloud,
            check,
            setup,
            capture,
            clock,
            mode,
        }
    }

    fn directory(&self) -> LoginDirectory {
        LoginDirectory::beside(&self.root.path().join("state/runner-state.json"))
    }

    fn recorded(&self) -> Option<ReadinessDocument> {
        ReadinessDocument::load(&readiness_path(
            &self.root.path().join("state/runner-state.json"),
        ))
        .unwrap()
    }

    async fn pass(&self) -> ReadinessDocument {
        match self.setup.run_pass().await {
            SetupOutcome::Recorded(document) => document,
            other => panic!("setup did not record readiness: {other:?}"),
        }
    }

    fn setup_records(&self) -> Vec<serde_json::Map<String, serde_json::Value>> {
        self.capture
            .events()
            .into_iter()
            .filter(|event| event["event.name"] == SETUP_EVENT)
            .collect()
    }
}

impl Fixture {
    fn learn_cloud(&self) {
        self.mode.learn(Some(CredentialMode::Cloud));
    }

    fn learn_host(&self) {
        self.mode.learn(Some(CredentialMode::Host));
    }

    fn readiness_path(&self) -> PathBuf {
        readiness_path(&self.root.path().join("state/runner-state.json"))
    }

    fn assert_pass_failure(&self, error_type: &str, cause: &str) {
        let records = self.setup_records();
        assert_eq!(records.len(), 1, "{records:?}");
        let record = &records[0];
        assert_eq!(record["um.outcome"], "failure", "{record:?}");
        assert_eq!(record["error.type"], error_type, "{record:?}");
        assert_eq!(record["um.failure.cause_type"], cause, "{record:?}");
        assert!(
            !serde_json::to_string(record)
                .unwrap()
                .contains(self.root.path().to_str().unwrap())
        );
    }
}

fn set_mode(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

fn write_private(path: &Path, bytes: &[u8]) {
    fs::write(path, bytes).unwrap();
    set_mode(path, 0o600);
}

fn recorded_by(answer: &SetupAnswer) -> &ReadinessDocument {
    match &answer.outcome {
        SetupOutcome::Recorded(document) => document,
        other => panic!("setup did not record readiness: {other:?}"),
    }
}

#[tokio::test]
async fn a_runner_reports_its_raw_host_selection_and_records_declaration_readiness() {
    let bedrock = ClaudeCodeCloudProvider::Bedrock;
    for (value, state) in [
        ("1", DeclarationState::Found),
        ("", DeclarationState::NotFound),
    ] {
        let fixture = Fixture::with_environment([("CLAUDE_CODE_USE_BEDROCK", value)]);
        fixture.learn_cloud();
        let id = "hcd_00000000000000000000000001";
        fixture.cloud.answer_declarations(Ok(vec![HostDeclaration {
            id: id.to_owned(),
            cloud_provider: bedrock,
        }]));

        fixture.pass().await;
        let recorded = fixture.recorded().unwrap();
        assert_eq!(recorded.declarations.len(), 1);
        let declaration = &recorded.declarations[0];
        assert_eq!(declaration.id, id);
        assert_eq!(declaration.cloud_provider, bedrock);
        assert_eq!(declaration.state, state);
        let reports = fixture.cloud.declaration_reports();
        assert_eq!(
            reports[0].selected,
            if value.is_empty() {
                vec![]
            } else {
                vec![bedrock]
            }
        );

        fixture
            .cloud
            .answer_declarations(Err(CloudFailure::Transport));
        fixture.pass().await;
        assert_eq!(
            fixture.recorded().unwrap().declarations,
            recorded.declarations
        );

        let reports = fixture.cloud.declaration_reports();
        fixture.learn_host();
        fixture.pass().await;
        assert_eq!(fixture.cloud.declaration_reports(), reports);
        assert!(fixture.recorded().unwrap().declarations.is_empty());
    }
}

#[tokio::test]
async fn checks_a_newly_found_declaration_on_schedule_and_every_found_declaration_on_sync() {
    let bedrock = ClaudeCodeCloudProvider::Bedrock;
    let fixture = Fixture::with_environment([("CLAUDE_CODE_USE_MANTLE", "1")]);
    fixture.cloud.answer_declarations(Ok(vec![HostDeclaration {
        id: "hcd_00000000000000000000000001".to_owned(),
        cloud_provider: bedrock,
    }]));
    fixture
        .check
        .answer_declaration_check(LoginCheckOutcome::Answered(HarnessLoginOutcome::Accepted));

    let document = fixture.pass().await;
    assert_eq!(fixture.check.checked_declarations(), [bedrock]);
    assert_eq!(
        document.declarations[0].last_use.unwrap().outcome,
        UseOutcome::Accepted
    );
    assert_eq!(
        fixture.cloud.declaration_reports().last().unwrap().checks,
        [HostDeclarationCheck {
            cloud_provider: bedrock,
            outcome: UseOutcome::Accepted,
            checked_at: now(),
        }]
    );

    fixture.pass().await;
    assert_eq!(fixture.check.checked_declarations(), [bedrock]);

    fixture.clock.store(60, Ordering::SeqCst);
    fixture
        .check
        .answer_declaration_check(LoginCheckOutcome::Answered(HarnessLoginOutcome::Refused));
    let answer = fixture.setup.set_up(SetupCaller::Sync).await;
    assert_eq!(fixture.check.checked_declarations(), [bedrock, bedrock]);
    let checked_at = now() + time::Duration::seconds(60);
    assert_eq!(
        recorded_by(&answer).declarations[0].last_use,
        Some(LastUse {
            outcome: UseOutcome::Refused,
            at: checked_at,
            resets_at: None,
        })
    );
    assert_eq!(
        fixture.cloud.declaration_reports().last().unwrap().checks,
        [HostDeclarationCheck {
            cloud_provider: bedrock,
            outcome: UseOutcome::Refused,
            checked_at,
        }]
    );
}

#[test]
fn an_admission_without_a_mode_learns_declarations_without_a_setup_pass() {
    let bedrock = ClaudeCodeCloudProvider::Bedrock;
    let fixture = Fixture::with_environment([("CLAUDE_CODE_USE_BEDROCK", "1")]);
    fixture.cloud.answer_declarations(Ok(vec![HostDeclaration {
        id: "hcd_00000000000000000000000001".to_owned(),
        cloud_provider: bedrock,
    }]));
    let admission = fixture.setup.set_up_admission(None, BOOT, RUN, ASSIGNMENT);
    assert!(admission.agent_logins.is_none());
    assert_eq!(
        admission.grants.unwrap().declarations[0].state,
        DeclarationState::Found
    );
    assert_eq!(fixture.cloud.declaration_reports().len(), 1);
}

#[tokio::test]
async fn a_pass_that_cannot_read_or_replace_its_record_or_start_records_why() {
    // Loading the readiness document: a directory the runner cannot remove
    // stands in its place.
    let fixture = Fixture::new();
    fs::create_dir_all(fixture.readiness_path().join("occupied")).unwrap();
    assert_eq!(fixture.setup.run_pass().await, SetupOutcome::Failed);
    assert_eq!(fixture.cloud.declaration_reports().len(), 0);
    fixture.assert_pass_failure("agent_login_readiness_load_failed", "permission_denied");

    // Writing it: the state directory is read-only.
    let fixture = Fixture::new();
    let state = fixture.root.path().join("state");
    set_mode(&state, 0o500);
    let outcome = fixture.setup.run_pass().await;
    set_mode(&state, 0o700);
    assert_eq!(outcome, SetupOutcome::Failed);
    fixture.assert_pass_failure("agent_login_readiness_write_failed", "permission_denied");

    // Spawning the setup thread.
    let fixture = Fixture::new();
    let outcome = fixture
        .setup
        .set_up_on(SetupCaller::Schedule, |_| {
            Err(std::io::ErrorKind::WouldBlock.into())
        })
        .await;
    assert_eq!(outcome.outcome, SetupOutcome::Failed);
    assert_eq!(fixture.cloud.declaration_reports().len(), 0);
    fixture.assert_pass_failure("agent_login_setup_spawn_failed", "io_error");
}

#[tokio::test]
async fn an_ended_setup_stops_its_pass_and_is_waited_for_until_its_thread_lets_it_go() {
    let fixture = Fixture::new();
    let (held, arrival) = fixture.cloud.hold_next_declaration();
    // The pass's future borrows the fixture's setup; only its thread holds a
    // reference of its own.
    let mut pass = std::pin::pin!(fixture.setup.set_up(SetupCaller::Schedule));
    assert_eq!(pass.as_mut().now_or_never(), None);
    tokio::task::spawn_blocking(move || arrival.recv())
        .await
        .unwrap()
        .expect("the pass asked Cloud");

    fixture.setup.close();
    let mut exited = std::pin::pin!(fixture.setup.threads_exited());
    assert_eq!(exited.as_mut().now_or_never(), None);
    drop(held);
    with_watchdog(exited)
        .await
        .expect("the ended setup's thread did not exit once its request was answered");

    assert_eq!(Arc::strong_count(&fixture.setup), 1);
    let outcome = with_watchdog(pass).await.unwrap().outcome;
    assert!(matches!(outcome, SetupOutcome::Busy(_)), "{outcome:?}");

    // An ended setup starts no thread.
    let mut spawned = false;
    let answer = fixture
        .setup
        .set_up_on(SetupCaller::Sync, |_| {
            spawned = true;
            Ok(())
        })
        .await;
    assert_eq!(
        answer,
        SetupAnswer {
            outcome: SetupOutcome::Busy(None),
            mode: None,
        }
    );
    assert!(!spawned);
}

#[tokio::test]
async fn a_pass_over_a_record_it_cannot_load_proceeds_as_if_nothing_were_recorded() {
    let valid = serde_json::to_vec(&serde_json::json!({
        "schemaVersion": 3,
        "signIns": [],
        "updatedAt": "2026-11-12T01:00:00Z",
        "providers": [],
    }))
    .unwrap();
    let newer = serde_json::to_vec(&serde_json::json!({
        "schemaVersion": 3,
        "updatedAt": "2026-11-12T01:00:00Z",
        "providers": [],
    }))
    .unwrap();
    for (mode, contents, cause) in [
        (0o644, valid, "permission_denied"),
        (0o600, b"{\"schemaVersion\": 2,".to_vec(), "invalid_data"),
        (0o600, newer, "invalid_data"),
    ] {
        let fixture = Fixture::new();
        fs::create_dir(fixture.directory().path()).unwrap();
        write_private(
            &fixture.directory().path().join("claude-code.token"),
            b"sk-ant-oat01-kept",
        );
        write_private(&fixture.readiness_path(), &contents);
        set_mode(&fixture.readiness_path(), mode);

        let document = fixture.pass().await;

        assert!(
            !fixture
                .directory()
                .path()
                .join("claude-code.token")
                .exists(),
            "{cause}"
        );
        assert_eq!(fixture.recorded().as_ref(), Some(&document), "{cause}");
        let failures = fixture
            .setup_records()
            .into_iter()
            .filter(|record| record.contains_key("error.type"))
            .collect::<Vec<_>>();
        assert_eq!(failures.len(), 1, "{failures:?}");
        assert_eq!(
            failures[0]["error.type"],
            "agent_login_readiness_load_failed"
        );
        assert_eq!(failures[0]["um.failure.cause_type"], cause);

        // The next pass reads the record it wrote and fails nothing.
        let records = fixture.setup_records().len();
        assert_eq!(fixture.pass().await, document, "{cause}");
        assert_eq!(fixture.setup_records().len(), records, "{cause}");
    }
}

#[tokio::test]
async fn a_pass_keeps_the_entry_of_a_provider_this_build_does_not_know() {
    let fixture = Fixture::new();
    let gemini = serde_json::json!({
        "provider": "gemini",
        "state": "delivered",
        "credentialId": "agl_01k0z6r1w8f4jy2m7q9v3x5abc",
    });
    write_private(
        &fixture.readiness_path(),
        &serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 3,
            "signIns": [],
            "updatedAt": "2026-11-12T01:00:00Z",
            "providers": [gemini],
        }))
        .unwrap(),
    );

    fixture.pass().await;

    let written: serde_json::Value =
        serde_json::from_slice(&fs::read(fixture.readiness_path()).unwrap()).unwrap();
    assert_eq!(
        written["providers"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|entry| entry["provider"] == "gemini")
            .collect::<Vec<_>>(),
        [&gemini]
    );
}

#[tokio::test]
async fn a_pass_first_removes_the_temporary_files_its_killed_writes_left() {
    let fixture = Fixture::new();
    let directory = fixture.directory();
    let state = fixture.root.path().join("state");
    fs::create_dir(directory.path()).unwrap();
    // What a write killed between creating its temporary file and the
    // rename leaves, as `<prefix>.<pid>.<sequence>`.
    let leftovers = [
        directory
            .path()
            .join(".useful-claude-code.token.tmp.4242.2"),
        state.join(".runner-agent-logins.json.tmp.4242.3"),
    ];
    for leftover in &leftovers {
        write_private(leftover, b"interrupted write");
    }
    // Enrollment's own temporary file, files of other names, and a link of
    // a swept name are not the pass's to remove; the link is not followed.
    let outside = fixture.root.path().join("home/outside");
    write_private(&outside, b"outside");
    let link = directory
        .path()
        .join(".useful-claude-code.token.tmp.4242.4");
    std::os::unix::fs::symlink(&outside, &link).unwrap();
    let kept = [
        state.join(".runner-state.tmp.4242.5"),
        state.join(".runner-agent-logins.json.tmp.notes"),
        directory.path().join("notes"),
    ];
    for other in &kept {
        write_private(other, b"other");
    }

    fixture.pass().await;
    for leftover in &leftovers {
        assert!(!leftover.exists(), "{leftover:?}");
    }
    for other in kept.iter().chain([&outside]) {
        assert!(other.is_file(), "{other:?}");
    }
    assert!(
        fs::symlink_metadata(&link)
            .unwrap()
            .file_type()
            .is_symlink()
    );
}

fn credential_source_records(
    capture: &TestCapture,
) -> Vec<serde_json::Map<String, serde_json::Value>> {
    capture
        .events()
        .into_iter()
        .filter(|event| event["event.name"] == CREDENTIAL_SOURCES_EVENT)
        .collect()
}

#[test]
fn a_credential_source_report_cloud_does_not_take_is_recorded_unless_cloud_lacks_the_route() {
    let fixture = Fixture::new();
    let request = CredentialPicksRequest {
        boot_id: BOOT.to_owned(),
        assignment_id: ASSIGNMENT.to_owned(),
        picks: vec![CredentialPick::whole_run(
            "linear",
            CredentialPickSource::Credential {
                credential_id: Some(crate::service::FAKE_GRANT_ID.to_owned()),
            },
        )],
    };

    // A report Cloud records, and one a Cloud without the route answers,
    // write nothing.
    for answer in [Ok(()), Err(CredentialPicksFailure::NoRoute)] {
        fixture.cloud.answer_credential_picks(answer);
        fixture.setup.report_credential_picks(&request);
    }
    assert_eq!(
        fixture.cloud.credential_pick_reports(),
        [request.clone(), request.clone()]
    );
    assert!(credential_source_records(&fixture.capture).is_empty());

    // Each other failure writes one record with the assignment and the
    // closed cause, and nothing of the report.
    for (failure, cause, status) in [
        (CloudFailure::Status(409), "http_status", Some(409)),
        (CloudFailure::Status(503), "http_status", Some(503)),
        (CloudFailure::Transport, "transport", None),
        (CloudFailure::InvalidResponse, "invalid_response", None),
    ] {
        fixture
            .cloud
            .answer_credential_picks(Err(CredentialPicksFailure::Cloud(failure)));
        let before = credential_source_records(&fixture.capture).len();

        fixture.setup.report_credential_picks(&request);

        let records = credential_source_records(&fixture.capture);
        assert_eq!(records.len(), before + 1, "{failure:?}");
        let record = &records[before];
        let mut expected = serde_json::json!({
            "um.assignment.id": ASSIGNMENT,
            "um.credential_sources.failure_cause": cause,
        });
        if let Some(status) = status {
            expected["um.credential_sources.http_status"] = status.into();
        }
        let attributes: serde_json::Map<_, _> = record
            .iter()
            .filter(|(key, _)| {
                key.starts_with("um.credential_sources.") || *key == "um.assignment.id"
            })
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect();
        assert_eq!(&attributes, expected.as_object().unwrap(), "{failure:?}");
        assert_eq!(record["um.outcome"], "failure");
        let written = serde_json::to_string(record).unwrap();
        assert!(
            !written.contains("pgr_") && !written.contains("linear"),
            "{written}"
        );
    }
}

#[test]
fn a_token_failure_report_records_only_the_assignment_and_closed_cause() {
    use crate::agent_login::cloud::{TokenFailureOutcome, TokenFailureRefusal};

    let fixture = Fixture::new();
    let request = TokenFailureRequest {
        boot_id: BOOT.to_owned(),
        assignment_id: ASSIGNMENT.to_owned(),
        token_id: "itk_00000000000000000000000001".to_owned(),
        version: 3,
        outcome: TokenFailureOutcome::Refused,
    };
    let events = || {
        fixture
            .capture
            .events()
            .into_iter()
            .filter(|event| event["event.name"] == TOKEN_FAILURE_REPORT_EVENT)
            .collect::<Vec<_>>()
    };
    fixture.cloud.answer_token_failure(Ok(()));
    assert!(fixture.setup.report_token_failure(&request));
    for settled in [
        TokenFailureReportFailure::NoRoute,
        TokenFailureReportFailure::Refused(TokenFailureRefusal::CredentialUnknown),
        TokenFailureReportFailure::Refused(TokenFailureRefusal::AssignmentNotCurrent),
    ] {
        fixture.cloud.answer_token_failure(Err(settled));
        assert!(!fixture.setup.report_token_failure(&request));
    }
    assert!(events().is_empty());

    fixture
        .cloud
        .answer_token_failure(Err(TokenFailureReportFailure::Cloud(
            CloudFailure::Transport,
        )));
    assert!(!fixture.setup.report_token_failure(&request));
    let events = events();
    assert_eq!(events.len(), 1);
    let record = &events[0];
    assert_eq!(record["um.assignment.id"], ASSIGNMENT);
    assert_eq!(record["error.type"], "transport");
    assert_eq!(record["um.outcome"], "failure");
    let written = serde_json::to_string(record).unwrap();
    assert!(!written.contains(&request.token_id));
    assert!(!written.contains("refused"));
}
