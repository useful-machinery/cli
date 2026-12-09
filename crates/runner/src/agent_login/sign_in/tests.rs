use std::fs;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::sync::{OnceLock, Weak};

use serde_json::{Value, json};
use tokio::sync::oneshot;

use super::wire::SessionReport;
use super::*;
use crate::agent_login::readiness::LastUse;
use crate::control_protocol::{AgentLoginProvider, SignInState as LoginState};
use crate::service::with_watchdog;

const ADA: &str = "rsi_00000000000000000000000001";
const BOB: &str = "rsi_00000000000000000000000002";
const SESSION: &str = "rss_00000000000000000000000001";
const BOB_SESSION: &str = "rss_00000000000000000000000002";
const RENEWAL: &str = "rss_00000000000000000000000003";
const CODEX_ANSWER: &[u8] = include_bytes!(
    "../../../../../tests/fixtures/runner-credential-sign-ins/v1/response-codex.json"
);

fn decode_answer(answer: &Value) -> Result<SignInAnswer, CloudFailure> {
    SignInAnswer::decode(&serde_json::to_vec(answer).unwrap())
}

#[test]
fn sign_in_answers_accept_codex_device_and_browser_sessions() {
    let answer = SignInAnswer::decode(CODEX_ANSWER).unwrap();
    assert_eq!(answer.sign_ins.len(), 1);
    assert_eq!(answer.sessions.len(), 2);

    let mut answer: Value = serde_json::from_slice(CODEX_ANSWER).unwrap();
    answer["sessions"][0]["state"] = "awaiting_approval".into();
    assert!(decode_answer(&answer).is_ok());

    answer["sessions"][0]["sealedCode"] = answer["sessions"][1]["sealedCode"].clone();
    assert!(matches!(
        decode_answer(&answer),
        Err(CloudFailure::InvalidResponse)
    ));
}

#[test]
fn sign_in_answers_refuse_mismatched_providers_and_methods() {
    let codex: Value = serde_json::from_slice(CODEX_ANSWER).unwrap();
    let mut answer = codex.clone();
    answer["sessions"][0]["method"] = "claudeai".into();
    assert!(matches!(
        decode_answer(&answer),
        Err(CloudFailure::InvalidResponse)
    ));

    answer = codex.clone();
    answer["signIns"][0]["provider"] = "claude_code".into();
    answer["sessions"][0]["provider"] = "claude_code".into();
    assert!(matches!(
        decode_answer(&answer),
        Err(CloudFailure::InvalidResponse)
    ));

    answer = codex.clone();
    answer["sessions"][0]["sso"] = true.into();
    assert!(matches!(
        decode_answer(&answer),
        Err(CloudFailure::InvalidResponse)
    ));

    answer = codex;
    answer["signIns"][0]["provider"] = "claude_code".into();
    assert!(matches!(
        decode_answer(&answer),
        Err(CloudFailure::InvalidResponse)
    ));
}

#[test]
fn device_code_progress_matches_the_runner_report_fixture() {
    let request: Value = serde_json::from_slice(include_bytes!(
        "../../../../../tests/fixtures/runner-credential-sign-ins/v1/request-device-code.json"
    ))
    .unwrap();
    let report = SessionReport {
        id: "rss_00000000000000000000000002".to_owned(),
        progress: SessionProgress::AwaitingApproval {
            authorization_url: "https://auth.openai.com/codex/device".to_owned(),
            user_code: "ABCD-EFGH".to_owned(),
        },
    };
    assert_eq!(
        serde_json::to_value(report).unwrap(),
        request["sessions"][0]
    );
}

#[test]
fn an_unavailable_codex_program_leaves_a_claude_session_running() {
    let root = tempfile::tempdir().unwrap();
    let sign_ins_owner = Arc::new(OnceLock::<Weak<SignIns>>::new());
    let observed_sign_ins = Arc::clone(&sign_ins_owner);
    let (send_report, receive_report) = oneshot::channel();
    let send_report = Mutex::new(Some(send_report));
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .on_thread_park(move || {
            // The session has run as far as it can without more input.
            if let Some(sign_ins) = observed_sign_ins.get().and_then(Weak::upgrade)
                && let Some(claude) = sign_ins.state.lock().unwrap().sessions.get(SESSION)
                && let Some(report) = claude.report(SESSION)
                && let Some(send_report) = send_report.lock().unwrap().take()
            {
                let _ = send_report.send(report);
            }
        })
        .build()
        .unwrap();
    let executable = root.path().join("claude");
    fs::write(
        &executable,
        b"#!/bin/sh\n\
          test \"$*\" = 'auth login' || exit 1\n\
          printf '%s\\n' 'https://claude.ai/oauth/authorize'\n\
          read -r code\n",
    )
    .unwrap();
    fs::set_permissions(&executable, fs::Permissions::from_mode(0o700)).unwrap();
    let sign_ins = Arc::new(
        SignIns::open(
            runtime.handle().clone(),
            &LoginDirectory::beside(&root.path().join("state.json")),
            Some(SignInProgram::new(&executable)),
            None,
            crate::telemetry::test_recorder("sign-ins").0,
        )
        .unwrap(),
    );
    sign_ins_owner.set(Arc::downgrade(&sign_ins)).unwrap();
    let mut answer: Value = serde_json::from_slice(CODEX_ANSWER).unwrap();
    let codex_session = answer["sessions"][0]["id"].as_str().unwrap().to_owned();
    answer["sessions"][1] = json!({
        "id": SESSION,
        "signInId": BOB,
        "provider": "claude_code",
        "method": "claudeai",
        "sso": false,
        "state": "starting",
    });
    let mut state = sign_ins.state.lock().unwrap();
    state.report_due = true;
    sign_ins
        .exchange_locked(
            |_| decode_answer(&answer),
            None,
            &LoginHolds::default(),
            &mut state,
        )
        .unwrap();
    let codex_report = state.sessions[&codex_session]
        .report(&codex_session)
        .unwrap();
    let codex_report = serde_json::to_value(codex_report).unwrap();
    assert_eq!(codex_report["state"], "failed");
    assert_eq!(codex_report["failureReason"], "program_unavailable");
    drop(state);
    let claude_report = runtime
        .block_on(with_watchdog(receive_report))
        .expect("Claude Code should reach the authorization prompt")
        .expect("the runtime should deliver the report");
    let claude_report = serde_json::to_value(claude_report).unwrap();
    assert_eq!(claude_report["state"], "awaiting_code");
    assert_eq!(
        claude_report["authorizationUrl"],
        "https://claude.ai/oauth/authorize"
    );
}

#[test]
fn a_later_answer_cannot_change_a_sessions_provider() {
    let fixture = Fixture::new();
    let mut answer: Value = serde_json::from_slice(CODEX_ANSWER).unwrap();
    let mut state = fixture.sign_ins.state.lock().unwrap();
    fixture
        .sign_ins
        .exchange_locked(|_| decode_answer(&answer), None, &fixture.holds, &mut state)
        .unwrap();
    answer["sessions"] = json!([]);
    answer["signIns"][0]["provider"] = "claude_code".into();
    assert_eq!(
        fixture.sign_ins.exchange_locked(
            |_| decode_answer(&answer),
            None,
            &fixture.holds,
            &mut state,
        ),
        Err(ExchangeFailure::Cloud(CloudFailure::InvalidResponse))
    );
}

struct Fixture {
    root: tempfile::TempDir,
    runtime: tokio::runtime::Runtime,
    sign_ins: SignIns,
    holds: LoginHolds,
}

impl Fixture {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let sign_ins = SignIns::open(
            runtime.handle().clone(),
            &LoginDirectory::beside(&root.path().join("state.json")),
            None,
            None,
            crate::telemetry::test_recorder("sign-ins").0,
        )
        .unwrap();
        let mut state = sign_ins.state.lock().unwrap();
        state.first_answer = true;
        state.report_due = true;
        for (id, session) in [(ADA, SESSION), (BOB, BOB_SESSION)] {
            let mut stage = sign_ins.directories.stage(session).unwrap();
            fs::write(
                sign_ins
                    .directories
                    .staging_path(session)
                    .join("first-generation"),
                b"",
            )
            .unwrap();
            sign_ins
                .directories
                .install(&mut stage, id, 1, Provider::ClaudeCode)
                .unwrap();
            state.held.push(readiness(
                id.to_owned(),
                1,
                Provider::ClaudeCode,
                &signed_in(),
                None,
            ));
        }
        drop(state);
        Self {
            root,
            runtime,
            sign_ins,
            holds: LoginHolds::default(),
        }
    }

    fn hold(&self, id: &str, generation: u64, lease: &str) -> Option<PathBuf> {
        self.sign_ins
            .hold(
                &self.holds,
                lease,
                LoginHold {
                    assignment_id: "assignment".to_owned(),
                    command_epoch: 1,
                    provider: AgentLoginProvider::ClaudeCode,
                    agent_login_id: id.to_owned(),
                    generation,
                },
                false,
                OffsetDateTime::UNIX_EPOCH,
            )
            .filter(|selection| selection.unmet.is_none())
            .map(|selection| selection.path)
    }

    fn step_finished(&self, lease: &str, outcome: Option<AgentLoginUse>) {
        let last_use = outcome.map(|outcome| LastUse {
            outcome,
            at: OffsetDateTime::UNIX_EPOCH,
            resets_at: (outcome == AgentLoginUse::Exhausted)
                .then_some(OffsetDateTime::UNIX_EPOCH + time::Duration::hours(1)),
        });
        assert!(self.holds.release_sign_in("assignment", lease, last_use));
    }

    fn next_pass(&self) {
        self.runtime.block_on(async {
            with_watchdog(self.holds.next_pass_requested())
                .await
                .expect("a release should wake setup");
        });
    }

    fn exchange(&self, desired: &[(&str, u64)]) -> Value {
        let mut report = Value::Null;
        let mut state = self.sign_ins.state.lock().unwrap();
        // The scheduled pass refreshes the real program's status. These tests
        // keep the previously observed status and run the same reconciliation.
        state.report_due = true;
        self.sign_ins
            .exchange_locked(
                |request| {
                    report = serde_json::to_value(request).unwrap();
                    let answer = json!({
                        "schemaVersion": 1,
                        "signIns": desired.iter().map(|(id, generation)| json!({
                            "id": id, "generation": generation, "provider": "claude_code",
                        })).collect::<Vec<_>>(),
                        "sessions": [],
                    });
                    SignInAnswer::decode(&serde_json::to_vec(&answer).unwrap())
                },
                None,
                &self.holds,
                &mut state,
            )
            .unwrap();
        report
    }
}

fn signed_in() -> LoginStatus {
    LoginStatus {
        state: LoginState::SignedIn,
        login_expires_at: None,
    }
}

#[test]
fn installed_codex_sign_in_uses_codex_for_status_and_logout() {
    let root = tempfile::tempdir().unwrap();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();
    let executable = root.path().join("codex");
    fs::write(
        &executable,
        b"#!/bin/sh\n\
          case \"$CODEX_HOME\" in /*) ;; *) exit 2 ;; esac\n\
          test \"$CODEX_HOME\" -ef . && test -z \"$CLAUDE_CONFIG_DIR\" || exit 2\n\
          case \"$*\" in\n\
            'login status') printf '%s\\n' 'status is determined by the exit code'; test -f signed-in ;;\n\
            'logout') test -f installed && printf '%s' logged-out > ../logout-marker ;;\n\
            *) exit 2 ;;\n\
          esac\n",
    )
    .unwrap();
    fs::set_permissions(&executable, fs::Permissions::from_mode(0o700)).unwrap();
    let sign_ins = SignIns::open(
        runtime.handle().clone(),
        &LoginDirectory::beside(&root.path().join("state.json")),
        None,
        Some(SignInProgram::codex(&executable)),
        crate::telemetry::test_recorder("sign-ins").0,
    )
    .unwrap();
    let holds = LoginHolds::default();
    let stage = sign_ins.directories.stage(SESSION).unwrap();
    let staging = sign_ins.directories.staging_path(SESSION);
    fs::write(staging.join("signed-in"), b"").unwrap();
    fs::write(staging.join("installed"), b"").unwrap();
    let mut state = sign_ins.state.lock().unwrap();
    state.first_answer = true;
    state.report_due = true;
    state.pending.insert(
        ADA.to_owned(),
        PendingInstall {
            generation: 1,
            provider: Provider::Codex,
            completed: CompletedSession {
                stage,
                status: signed_in(),
            },
        },
    );
    let mut answer = json!({
        "schemaVersion": 1,
        "signIns": [{"id": ADA, "generation": 1, "provider": "codex"}],
        "sessions": [],
    });
    sign_ins
        .exchange_locked(|_| decode_answer(&answer), None, &holds, &mut state)
        .unwrap();
    assert_eq!(state.held[0].provider, AgentLoginProvider::Codex);
    drop(state);
    assert!(
        sign_ins
            .hold(
                &holds,
                "wrong-agent",
                LoginHold {
                    assignment_id: "assignment".to_owned(),
                    command_epoch: 1,
                    provider: AgentLoginProvider::ClaudeCode,
                    agent_login_id: ADA.to_owned(),
                    generation: 1,
                },
                false,
                OffsetDateTime::UNIX_EPOCH,
            )
            .is_none()
    );
    let directory = staging;
    let mut state = sign_ins.state.lock().unwrap();
    let mut refresh = |answer: &Value| {
        let mut report = Value::Null;
        sign_ins
            .exchange_locked(
                |request| {
                    report = serde_json::to_value(request).unwrap();
                    decode_answer(answer)
                },
                Some(&[]),
                &holds,
                &mut state,
            )
            .unwrap();
        report
    };
    let report = refresh(&answer);
    assert_eq!(report["signIns"][0]["state"], "signed_in");
    assert!(report["signIns"][0].get("loginExpiresAt").is_none());
    fs::remove_file(directory.join("signed-in")).unwrap();
    assert_eq!(refresh(&answer)["signIns"][0]["state"], "signed_out");
    answer["signIns"] = json!([]);
    refresh(&answer);
    assert_eq!(
        fs::read(directory.with_file_name("logout-marker")).unwrap(),
        b"logged-out"
    );
    assert!(!directory.exists());
    assert!(
        !directory
            .with_file_name(format!(".generation-{ADA}"))
            .exists()
    );

    assert_eq!(refresh(&answer)["signIns"], json!([]));
}

#[test]
fn opening_the_store_upgrades_a_legacy_claude_sign_in_once() {
    let fixture = Fixture::new();
    let login = LoginDirectory::beside(&fixture.root.path().join("state.json"));
    let store = login.path().join("sign-ins");
    let legacy = [(ADA, ""), (BOB, " claude_code")].map(|(id, provider)| {
        let directory = store.join(id);
        fs::create_dir_all(&directory).unwrap();
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).unwrap();
        let metadata = fs::metadata(&directory).unwrap();
        let fields = format!("1 {} {}", metadata.dev(), metadata.ino());
        let record = store.join(format!(".generation-{id}"));
        fs::write(&record, format!("{fields}{provider}\n")).unwrap();
        fs::set_permissions(&record, fs::Permissions::from_mode(0o600)).unwrap();
        (record, format!("{fields} claude_code {id}\n"))
    });
    const MISMATCHED: &str = "rsi_00000000000000000000000003";
    fs::create_dir(store.join(MISMATCHED)).unwrap();
    let mismatched_record = store.join(format!(".generation-{MISMATCHED}"));
    let mismatched_fields = b"1 0 0\n";
    fs::write(&mismatched_record, mismatched_fields).unwrap();
    fs::set_permissions(&mismatched_record, fs::Permissions::from_mode(0o600)).unwrap();

    let (claude, codex) = fake_sign_in_program(fixture.root.path());
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();
    let sign_ins = SignIns::open(
        runtime.handle().clone(),
        &login,
        Some(claude),
        Some(codex),
        crate::telemetry::test_recorder("sign-ins").0,
    )
    .unwrap();
    let rewritten = legacy.each_ref().map(|(record, expected)| {
        assert_eq!(&fs::read_to_string(record).unwrap(), expected);
        fs::metadata(record).unwrap().ino()
    });
    assert_eq!(fs::read(&mismatched_record).unwrap(), mismatched_fields);
    SignInDirectories::open(&login).unwrap();
    for ((record, _), inode) in legacy.iter().zip(rewritten) {
        assert_eq!(fs::metadata(record).unwrap().ino(), inode);
    }

    let mut state = sign_ins.state.lock().unwrap();
    sign_ins
        .exchange_locked(
            |request| {
                let report = serde_json::to_value(request).unwrap();
                assert_eq!(report["signIns"].as_array().unwrap().len(), 2);
                assert_eq!(report["signIns"][0]["id"], ADA);
                assert_eq!(report["signIns"][0]["generation"], 1);
                assert_eq!(report["signIns"][0]["state"], "signed_in");
                assert!(report["signIns"][0].get("provider").is_none());
                decode_answer(&json!({
                    "schemaVersion": 1,
                    "signIns": [
                        {"id": ADA, "generation": 1, "provider": "claude_code"},
                        {"id": BOB, "generation": 1, "provider": "claude_code"}
                    ],
                    "sessions": [],
                }))
            },
            Some(&[]),
            &fixture.holds,
            &mut state,
        )
        .unwrap();
    assert_eq!(state.held[0].provider, AgentLoginProvider::ClaudeCode);
    drop(state);
    for id in [ADA, BOB] {
        let selection = sign_ins
            .hold(
                &fixture.holds,
                id,
                LoginHold {
                    assignment_id: "assignment".to_owned(),
                    command_epoch: 1,
                    provider: AgentLoginProvider::ClaudeCode,
                    agent_login_id: id.to_owned(),
                    generation: 1,
                },
                false,
                OffsetDateTime::UNIX_EPOCH,
            )
            .unwrap();
        assert_eq!(selection.path, store.join(id));
    }
}

#[test]
fn the_first_answer_removes_unrecorded_sign_in_directories() {
    let fixture = Fixture::new();
    let ada = fixture.hold(ADA, 1, "ada").unwrap();
    let bob = fixture.hold(BOB, 1, "bob").unwrap();
    let unrecorded = [
        RENEWAL,
        "rsi_00000000000000000000000003",
        ".staging-rss_00000000000000000000000003",
        ".previous-rss_00000000000000000000000003",
    ]
    .map(|name| ada.with_file_name(name));
    for directory in &unrecorded {
        fs::create_dir(directory).unwrap();
    }
    fixture.sign_ins.state.lock().unwrap().first_answer = false;
    fixture.exchange(&[(ADA, 1), (BOB, 1)]);
    assert!(ada.is_dir());
    assert!(bob.is_dir());
    for directory in &unrecorded {
        assert!(
            !directory.exists(),
            "left unrecorded directory {directory:?}"
        );
    }
}

#[test]
fn a_completed_session_is_leased_in_its_original_directory() {
    const NEW_SIGN_IN: &str = "rsi_00000000000000000000000003";
    let fixture = Fixture::new();
    let stage = fixture.sign_ins.directories.stage(RENEWAL).unwrap();
    let path = fixture.sign_ins.directories.staging_path(RENEWAL);
    let created = fs::metadata(&path).unwrap();
    fixture.sign_ins.state.lock().unwrap().pending.insert(
        NEW_SIGN_IN.to_owned(),
        PendingInstall {
            generation: 1,
            provider: Provider::ClaudeCode,
            completed: CompletedSession {
                stage,
                status: signed_in(),
            },
        },
    );

    fixture.exchange(&[(ADA, 1), (BOB, 1), (NEW_SIGN_IN, 1)]);

    assert!(fixture.sign_ins.state.lock().unwrap().pending.is_empty());
    assert_eq!(fixture.hold(NEW_SIGN_IN, 1, "new"), Some(path.clone()));
    let installed = fs::metadata(&path).unwrap();
    assert_eq!(
        (installed.dev(), installed.ino()),
        (created.dev(), created.ino())
    );
}

#[test]
fn store_operations_keep_using_the_opened_directory_after_relocation() {
    let root = tempfile::tempdir().unwrap();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();
    let executable = root.path().join("fixture-program");
    fs::write(
        &executable,
        b"#!/bin/sh\n\
          test -f \"$CLAUDE_CONFIG_DIR/updated\" || exit 1\n\
          case \"$2\" in\n\
            status) printf '%s\\n' '{\"loggedIn\":true}' ;;\n\
            logout) printf '%s' \"$CLAUDE_CONFIG_DIR\" > \"${0%/*}/visited\" ;;\n\
          esac\n",
    )
    .unwrap();
    fs::set_permissions(&executable, fs::Permissions::from_mode(0o700)).unwrap();
    let login_directory = LoginDirectory::beside(&root.path().join("state.json"));
    let configured = login_directory.path().join("sign-ins");
    let sign_ins = SignIns::open(
        runtime.handle().clone(),
        &login_directory,
        Some(SignInProgram::new(&executable)),
        None,
        crate::telemetry::test_recorder("sign-ins").0,
    )
    .unwrap();
    let store = &sign_ins.directories;
    let mut stage = store.stage(SESSION).unwrap();
    fs::write(store.staging_path(SESSION).join("original"), b"retained").unwrap();
    store
        .install(&mut stage, ADA, 1, Provider::ClaudeCode)
        .unwrap();
    drop(stage);

    let retained = root.path().join("retained-store");
    fs::rename(&configured, &retained).unwrap();
    fs::create_dir_all(configured.join(SESSION)).unwrap();
    fs::create_dir(configured.join(RENEWAL)).unwrap();
    fs::write(configured.join(RENEWAL).join("updated"), b"replacement").unwrap();

    let stored = store.stored().unwrap();
    assert_eq!(stored.len(), 1);
    assert_eq!(stored[0].id, ADA);
    assert_eq!(stored[0].generation, 1);
    assert!(store.visible_path(&stored[0]).is_err());
    let mut stage = store.stage(RENEWAL).unwrap();
    let retained_stage = retained.join(RENEWAL);
    fs::write(retained_stage.join("updated"), b"new generation").unwrap();
    store
        .install(&mut stage, ADA, 2, Provider::ClaudeCode)
        .unwrap();
    drop(stage);
    let installed = store.installed(ADA).unwrap().unwrap();
    assert_eq!(installed.generation, 2);
    assert_eq!(
        fs::read(retained_stage.join("updated")).unwrap(),
        b"new generation"
    );
    let held = sign_ins.read_held(&[], &[]).unwrap();
    assert_eq!(held[0].state, LoginState::SignedOut);
    let mut state = SignInState {
        held,
        ending: BTreeSet::from([ADA.to_owned()]),
        ..SignInState::default()
    };
    sign_ins
        .remove_ended(&LoginHolds::default(), &mut state)
        .unwrap();
    assert!(state.held.is_empty());
    assert!(!root.path().join("visited").exists());
    store.clear_previous().unwrap();

    assert_eq!(fs::read_dir(&retained).unwrap().count(), 0);
    assert_eq!(fs::read_dir(&configured).unwrap().count(), 2);
    assert_eq!(fs::read_dir(configured.join(SESSION)).unwrap().count(), 0);
    assert_eq!(fs::read_dir(configured.join(RENEWAL)).unwrap().count(), 1);
    assert_eq!(
        fs::read(configured.join(RENEWAL).join("updated")).unwrap(),
        b"replacement"
    );
}

#[test]
fn removing_one_held_sign_in_waits_only_for_its_hold_and_release_wakes_setup() {
    let f = Fixture::new();
    let ada = f.hold(ADA, 1, "ada").unwrap();
    let bob = f.hold(BOB, 1, "bob").unwrap();
    assert_eq!(f.exchange(&[(BOB, 1)])["signIns"][0]["id"], ADA);
    assert!(ada.is_dir());
    assert!(f.sign_ins.state.lock().unwrap().busy);
    assert!(f.hold(ADA, 1, "late-ada").is_none());

    f.step_finished("ada", None);
    f.next_pass();
    f.exchange(&[(BOB, 1)]);
    assert!(!ada.exists());
    assert!(bob.is_dir());
    assert_eq!(
        f.exchange(&[(BOB, 1)])["signIns"].as_array().unwrap().len(),
        1
    );
}

#[test]
fn a_held_renewal_keeps_the_old_generation_until_the_last_release() {
    let f = Fixture::new();
    let original = f.hold(ADA, 1, "original").unwrap();
    let stage = f.sign_ins.directories.stage(RENEWAL).unwrap();
    let renewal = f.sign_ins.directories.staging_path(RENEWAL);
    fs::write(renewal.join("second-generation"), b"").unwrap();
    f.sign_ins.state.lock().unwrap().pending.insert(
        ADA.to_owned(),
        PendingInstall {
            generation: 2,
            provider: Provider::ClaudeCode,
            completed: CompletedSession {
                stage,
                status: signed_in(),
            },
        },
    );
    f.exchange(&[(ADA, 2), (BOB, 1)]);
    assert!(original.join("first-generation").is_file());
    assert!(f.hold(ADA, 3, "unrelated-generation").is_none());
    assert_eq!(f.hold(ADA, 2, "overlapping"), Some(original.clone()));

    f.step_finished("original", None);
    f.exchange(&[(ADA, 2), (BOB, 1)]);
    assert!(original.join("first-generation").is_file());
    f.step_finished("overlapping", Some(AgentLoginUse::Refused));
    f.next_pass();
    assert!(f.hold(ADA, 2, "after-release").is_none());
    let old = &f.exchange(&[(ADA, 2), (BOB, 1)])["signIns"][0];
    assert_eq!(old["generation"], 1);
    assert_eq!(old["lastUse"], "refused");
    assert_eq!(old["lastUseAt"], "1970-01-01T00:00:00Z");
    assert!(old.get("resetsAt").is_none());
    assert!(!original.exists());
    assert!(renewal.join("second-generation").is_file());
    let renewed = &f.exchange(&[(ADA, 2), (BOB, 1)])["signIns"][0];
    assert_eq!(renewed["generation"], 2);
    assert!(renewed.get("lastUse").is_none());
    assert_eq!(f.hold(ADA, 2, "renewed"), Some(renewal));
}

#[test]
fn a_sign_in_reports_its_exhaustion_and_reset_at_the_leased_generation() {
    let f = Fixture::new();
    f.hold(ADA, 1, "ada").unwrap();
    f.step_finished("ada", Some(AgentLoginUse::Exhausted));
    f.next_pass();
    let held = f.exchange(&[(ADA, 1), (BOB, 1)]);
    assert_eq!(held["signIns"][0]["generation"], 1);
    assert_eq!(held["signIns"][0]["lastUse"], "exhausted");
    assert_eq!(held["signIns"][0]["resetsAt"], "1970-01-01T01:00:00Z");
    assert!(held["signIns"][1].get("lastUse").is_none());
}
