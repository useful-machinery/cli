use std::fs;

use serde_json::{Value, json};

use super::*;
use crate::agent_login::readiness::LastUse;
use crate::control_protocol::{AgentLoginProvider, SignInState as LoginState};
use crate::service::with_watchdog;

const ADA: &str = "rsi_00000000000000000000000001";
const BOB: &str = "rsi_00000000000000000000000002";
const SESSION: &str = "rss_00000000000000000000000001";

struct Fixture {
    _root: tempfile::TempDir,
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
        let sign_ins = SignIns::new(
            runtime.handle().clone(),
            LoginDirectory::beside(&root.path().join("state.json")),
            None,
            crate::telemetry::test_recorder("sign-ins").0,
        );
        let mut state = sign_ins.state.lock().unwrap();
        state.first_answer = true;
        state.report_due = true;
        for id in [ADA, BOB] {
            let stage = sign_ins.directories.stage(SESSION).unwrap();
            fs::write(stage.path().join("first-generation"), b"").unwrap();
            sign_ins
                .directories
                .install(&stage, SESSION, id, 1)
                .unwrap();
            state
                .held
                .push(readiness(id.to_owned(), 1, &signed_in(), None));
        }
        drop(state);
        Self {
            _root: root,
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
    let stage = f.sign_ins.directories.stage(SESSION).unwrap();
    fs::write(stage.path().join("second-generation"), b"").unwrap();
    f.sign_ins.state.lock().unwrap().pending.insert(
        ADA.to_owned(),
        PendingInstall {
            session_id: SESSION.to_owned(),
            generation: 2,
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
    assert!(!original.join("first-generation").exists());
    assert!(original.join("second-generation").is_file());
    let renewed = &f.exchange(&[(ADA, 2), (BOB, 1)])["signIns"][0];
    assert_eq!(renewed["generation"], 2);
    assert!(renewed.get("lastUse").is_none());
    assert_eq!(f.hold(ADA, 2, "renewed"), Some(original));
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
