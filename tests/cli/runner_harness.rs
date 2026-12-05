use std::ffi::OsStr;
use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;

use serde_json::{Value, json};

use super::assignment::{AssignmentFixture, AssignmentSession, Source};
use super::claude_code_harness::{ClaudeCodeScript, ClaudeCodeStandIn};
use super::codex_harness::{CodexScript, CodexStandIn, client_frames, lead_thread_id};
use super::gateway::RunnerWelcome;
use super::harness::{PiScript, PiStandIn, RecordedLaunch, only_recorded_launch};
use super::pi_installation::quote;
use super::runner_agent_login::clear_service_credentials;
use super::workflow_run::fixture_path_with_host_tools;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Harness {
    Pi,
    Claude,
    Codex,
}

const ALL: &[Harness] = &[Harness::Pi, Harness::Claude, Harness::Codex];
const PI_MODEL: &str = "fixture/pi";
const CLAUDE_MODEL: &str = "fixture/claude";
const CODEX_MODEL: &str = "fixture/codex";
const CLAUDE_EFFORT: &str = "xhigh";
const CODEX_EFFORT: &str = "high";

impl Harness {
    fn name(self) -> &'static str {
        match self {
            Self::Pi => "pi",
            Self::Claude => "claude",
            Self::Codex => "codex",
        }
    }

    fn profile(self) -> Value {
        match self {
            Self::Pi => json!({"kind": "pi", "config": {"model": PI_MODEL, "thinking": "high"}}),
            Self::Claude => json!({
                "kind": "claude_code", "config": {"model": CLAUDE_MODEL, "effort": CLAUDE_EFFORT}
            }),
            Self::Codex => json!({
                "kind": "codex", "config": {"model": CODEX_MODEL, "effort": CODEX_EFFORT}
            }),
        }
    }
}

struct Harnesses {
    pi: PiStandIn,
    pi_session: String,
    claude: ClaudeCodeStandIn,
    codex: CodexStandIn,
    home: tempfile::TempDir,
    first_on_path: tempfile::TempDir,
}

impl Harnesses {
    fn new(claude: &ClaudeCodeScript, codex: &CodexScript) -> Self {
        let home = tempfile::tempdir().unwrap();
        fs::create_dir(home.path().join(".codex")).unwrap();
        let pi = PiScript::response();
        let session: Value = serde_json::from_str(pi.transcript.lines().next().unwrap()).unwrap();
        Self {
            pi: PiStandIn::new(&pi),
            pi_session: session["id"].as_str().unwrap().to_owned(),
            claude: ClaudeCodeStandIn::new(claude),
            codex: CodexStandIn::new(codex),
            home,
            first_on_path: tempfile::tempdir().unwrap(),
        }
    }

    fn succeeding() -> Self {
        Self::new(&ClaudeCodeScript::response(), &CodexScript::response())
    }

    fn shadow(&self, harness: Harness) {
        let directory = self.first_on_path.path();
        let executable = directory.join(harness.name());
        let witness = directory.join(format!("{}.shadow-ran", harness.name()));
        fs::write(
            &executable,
            format!(
                "#!/bin/sh\n: > {}\nexit 97\n",
                quote(witness.to_str().unwrap())
            ),
        )
        .unwrap();
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o700)).unwrap();
    }

    fn shadow_ran(&self, harness: Harness) -> bool {
        self.first_on_path
            .path()
            .join(format!("{}.shadow-ran", harness.name()))
            .exists()
    }

    async fn connect(&self, fixture: &AssignmentFixture) -> AssignmentSession {
        let path = fixture_path_with_host_tools(&[
            self.first_on_path.path(),
            self.pi.path_directory(),
            self.claude.path_directory(),
            self.codex.path_directory(),
        ]);
        AssignmentSession::connect_welcoming(
            Some((fixture.source_project_root(), Source::Available)),
            None,
            |_, _| None,
            |runner| {
                clear_service_credentials(runner);
                runner
                    .env("PATH", path)
                    .env("HOME", self.home.path())
                    .env("USEFUL_SOURCE_BRANCH", "inherited-branch")
                    .env("USEFUL_SOURCE_COMMIT_OID", "inherited-commit");
            },
            RunnerWelcome {
                credential_mode: Some("host"),
                ..RunnerWelcome::default()
            },
        )
        .await
    }

    fn launches(&self, harness: Harness) -> Vec<RecordedLaunch> {
        match harness {
            Harness::Pi => self.pi.launches(),
            Harness::Claude => self.claude.launches(),
            Harness::Codex => self.codex.launches(),
        }
    }

    fn assert_launches(&self, expected: &[Harness], session: &AssignmentSession) {
        let mut native_ids = Vec::new();
        for &harness in ALL {
            let launches = self.launches(harness);
            assert_eq!(
                launches.len(),
                usize::from(expected.contains(&harness)),
                "{harness:?}: {launches:?}"
            );
            if !launches.is_empty() {
                let launch = only_recorded_launch(launches);
                native_ids.push(match harness {
                    Harness::Pi => self.pi_session.clone(),
                    Harness::Claude => argument(&launch, "--session-id")
                        .to_str()
                        .unwrap()
                        .to_owned(),
                    Harness::Codex => lead_thread_id(launch.process.pid),
                });
            }
        }
        assert_frames_omit(session, &native_ids);
    }
}

fn assignment(selected: &[Harness], finalizer: Option<&Path>) -> AssignmentFixture {
    let mut workflow = json!({"schemaVersion": 1});
    if selected.is_empty() {
        workflow["steps"] = json!({"check": {"kind": "cmd", "command": {"argv": ["true"]}}});
    }
    let mut previous = None;
    for &harness in selected {
        let id = harness.name();
        workflow["agentProfiles"][id] = json!({"harness": harness.profile()});
        workflow["steps"][id] = json!({
            "kind": "agent",
            "agent": {
                "profile": id,
                "systemPrompt": "system.md",
                "message": {"text": [{"file": "system.md"}]}
            }
        });
        if let Some(previous) = previous {
            workflow["steps"][id]["dependsOn"] = json!([previous]);
        }
        previous = Some(id);
    }
    if let Some(marker) = finalizer {
        workflow["finalizers"] = json!({"verify": {
            "kind": "cmd",
            "command": {"argv": [
                "sh", "-c", r#"printf '%s\n' "$USEFUL_SOURCE_BRANCH" "$USEFUL_SOURCE_COMMIT_OID" > "$1""#,
                "verify", marker
            ]}
        }});
    }

    let mut fixture = AssignmentFixture::with_workflow_files(
        &workflow.to_string(),
        &[("system.md", "fixture instructions")],
    );
    fixture.offer["payload"]["credentialMode"] = "host".into();
    fixture.offer["payload"]["executionSpec"]["sourceBranch"] = "harness-test".into();
    let capacity = &mut fixture.offer["payload"]["executionSpec"]["capacity"];
    // The fixture supplies the one-step vector. These two shapes have different
    // transition bounds and retention budgets.
    let (general, selected, invocations, outbox) = match (selected.len(), finalizer.is_some()) {
        (3, false) => (18, 15, 3, 87_556_096),
        (1, true) => (16, 14, 2, 87_293_952),
        (0 | 1, false) => return fixture,
        _ => panic!("no offer capacity vector for this fixture shape"),
    };
    capacity["generalMaximumTransitions"] = general.into();
    capacity["selectedMaximumTransitions"] = selected.into();
    capacity["maximumInvocations"] = invocations.into();
    capacity["nativeSessionRetentionBytes"] = (4_194_304 * invocations).into();
    capacity["diagnosticRetentionBytes"] = (8_388_608 * invocations).into();
    capacity["aggregateRetentionBytes"] = (12_582_912 * invocations).into();
    capacity["encodedOutboxBytes"] = outbox.into();
    fixture
}

fn argument<'a>(launch: &'a RecordedLaunch, flag: &str) -> &'a OsStr {
    &launch
        .arguments
        .windows(2)
        .find(|pair| pair[0] == flag)
        .unwrap()[1]
}

pub(super) fn assert_frames_omit(session: &AssignmentSession, forbidden: &[impl AsRef<str>]) {
    for frame in std::iter::once(&session.hello).chain(&session.observed) {
        let encoded = frame.to_string();
        for value in forbidden {
            let value = value.as_ref();
            assert!(!encoded.contains(value), "frame exposed {value}: {frame}");
        }
    }
}

#[tokio::test]
async fn admission_only_requires_the_selected_harness() {
    for (missing, installed) in [
        (Harness::Pi, Harness::Claude),
        (Harness::Claude, Harness::Codex),
        (Harness::Codex, Harness::Pi),
    ] {
        let harnesses = Harnesses::succeeding();
        harnesses.shadow(missing);
        let unavailable = assignment(&[missing], None);
        let mut session = harnesses.connect(&unavailable).await;
        session
            .offer_and_prepare(&unavailable.offer, time::Duration::minutes(15))
            .await;
        let rejection = session
            .expect(&unavailable.offer, "assignment_rejected")
            .await;
        assert_eq!(
            rejection["payload"]["decline"],
            json!({
                "type": "runner_unable",
                "reason": "workflow_environment_unsupported",
                "diagnostic": {"stage": "admission", "declineCause": "admission_invalid"}
            }),
            "{missing:?}",
        );
        session.wait_for_idle().await;
        session.flush_observations().await;
        session.assert_never_accepted(&unavailable.offer);
        assert!(harnesses.shadow_ran(missing), "{missing:?}");
        harnesses.assert_launches(&[], &session);
        stop(&mut session).await;

        let available = assignment(&[installed], None);
        let mut session = harnesses.connect(&available).await;
        session.start(&available.offer).await;
        session.finish(&available.offer, "succeeded").await;
        session.flush_observations().await;
        harnesses.assert_launches(&[installed], &session);
        stop(&mut session).await;
    }
}

#[tokio::test]
async fn assignments_launch_each_declared_harness_once() {
    for selected in [
        &[][..],
        &[Harness::Pi],
        &[Harness::Claude],
        &[Harness::Codex],
        ALL,
    ] {
        let fixture = assignment(selected, None);
        let harnesses = Harnesses::succeeding();
        let mut session = harnesses.connect(&fixture).await;
        session.start(&fixture.offer).await;
        session.finish(&fixture.offer, "succeeded").await;
        session.flush_observations().await;
        harnesses.assert_launches(selected, &session);
        stop(&mut session).await;
    }
}

#[tokio::test]
async fn assignments_use_startup_installations_and_their_own_profiles() {
    let fixture = assignment(ALL, None);
    let harnesses = Harnesses::succeeding();
    let mut session = harnesses.connect(&fixture).await;
    for harness in [Harness::Claude, Harness::Codex] {
        harnesses.shadow(harness);
    }
    session.start(&fixture.offer).await;
    session.finish(&fixture.offer, "succeeded").await;
    for harness in [Harness::Claude, Harness::Codex] {
        assert!(!harnesses.shadow_ran(harness), "{harness:?}");
    }
    let pi = only_recorded_launch(harnesses.pi.launches());
    let claude = only_recorded_launch(harnesses.claude.launches());
    let codex = only_recorded_launch(harnesses.codex.launches());
    assert_eq!(argument(&pi, "--model"), PI_MODEL);
    assert_eq!(argument(&claude, "--model"), CLAUDE_MODEL);
    assert_eq!(argument(&claude, "--effort"), CLAUDE_EFFORT);
    let frames = client_frames(&codex);
    let turn = frames
        .iter()
        .find(|frame| frame["method"] == "turn/start")
        .unwrap();
    assert_eq!(turn["params"]["model"], CODEX_MODEL, "{turn}");
    assert_eq!(turn["params"]["effort"], CODEX_EFFORT, "{turn}");
    stop(&mut session).await;
}

#[tokio::test]
async fn claude_failure_is_reported_against_its_step() {
    let fixture = assignment(ALL, None);
    let mut claude = ClaudeCodeScript::response();
    let (init, _) = claude.frames.split_once('\n').unwrap();
    claude.frames = format!(
        "{init}\n{}\n",
        json!({
            "type": "result", "subtype": "error_during_execution", "is_error": true,
            "terminal_reason": "error_during_execution", "session_id": "$CLAUDE_SESSION"
        })
    );
    claude.exit_code = 1;
    let harnesses = Harnesses::new(&claude, &CodexScript::response());
    let mut session = harnesses.connect(&fixture).await;
    session.start(&fixture.offer).await;
    let failed = expect_failed_step(&mut session, &fixture.offer, "claude").await;
    assert_eq!(
        failed["payload"]["workflowEvent"]["detail"]["code"],
        "harness_failed"
    );
    session.finish(&fixture.offer, "failed").await;
    session.flush_observations().await;
    harnesses.assert_launches(&[Harness::Pi, Harness::Claude], &session);
    stop(&mut session).await;
}

async fn expect_failed_step(session: &mut AssignmentSession, offer: &Value, step: &str) -> Value {
    session
        .expect_matching(offer, "execution_transition", |frame| {
            let event = &frame["payload"]["workflowEvent"];
            event["eventType"] == "step_state_changed"
                && event["stepId"] == step
                && event["to"] == "failed"
        })
        .await
}

#[tokio::test]
async fn agent_and_finalizer_receive_the_offers_source() {
    let work = tempfile::tempdir().unwrap();
    let marker = work.path().join("verified-source");
    let fixture = assignment(&[Harness::Pi], Some(&marker));
    let harnesses = Harnesses::succeeding();
    let mut session = harnesses.connect(&fixture).await;
    session.start(&fixture.offer).await;
    session.finish(&fixture.offer, "succeeded").await;
    let spec = &fixture.offer["payload"]["executionSpec"];
    let branch = spec["sourceBranch"].as_str().unwrap();
    let oid = spec["primaryWorkspaceSource"]["commitOid"]
        .as_str()
        .unwrap();
    let launch = only_recorded_launch(harnesses.pi.launches());
    for (name, value) in [
        ("USEFUL_SOURCE_BRANCH", branch),
        ("USEFUL_SOURCE_COMMIT_OID", oid),
    ] {
        assert!(
            launch
                .process
                .environment
                .iter()
                .any(|(key, observed)| key == name && observed == value)
        );
    }
    assert_eq!(
        fs::read_to_string(marker).unwrap(),
        format!("{branch}\n{oid}\n")
    );
    stop(&mut session).await;
}

async fn stop(session: &mut AssignmentSession) {
    session.wait_for_idle().await;
    session.signal_stop();
    assert_eq!(session.wait_for_exit().await.code(), Some(0));
}

#[cfg(target_os = "linux")]
mod containment {
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt as _;
    use std::path::PathBuf;

    use rustix::process::{Pid, Signal, kill_process};
    use tokio::io::AsyncWriteExt as _;
    use useful_test_support::watchdog::host_scaled_watchdog;

    use super::super::assignment::{WATCHDOG, effect, step_host_pid};
    use super::super::codex_harness::{
        APPROVAL, CodexContainment, CodexFrame, CodexInterrupt, CodexProtocol, LEAD_THREAD,
        TURN_ID, lead_notification, terminal,
    };
    use super::super::harness::{ContainmentDescendant, wait_for_containment_marker};
    use super::super::workflow_run::process_is_live;
    use super::*;

    const READY: &str = "ready-for-shutdown";
    const PRIVATE_SENTINEL: &str = "private sentinel";

    struct Processes(tempfile::TempDir);

    impl Processes {
        fn new() -> Self {
            let control = tempfile::tempdir().unwrap();
            nix::unistd::mkfifo(
                &control.path().join("release"),
                nix::sys::stat::Mode::S_IRWXU,
            )
            .unwrap();
            Self(control)
        }

        fn script(
            &self,
            holds_stdout: bool,
            frames: impl IntoIterator<Item = CodexFrame>,
        ) -> CodexScript {
            let mut protocol = CodexProtocol {
                containment: Some(CodexContainment {
                    control: self.0.path().to_owned(),
                    descendant: Some(ContainmentDescendant::Stubborn { holds_stdout }),
                }),
                ..CodexProtocol::default()
            };
            protocol.turn.extend(frames);
            CodexScript {
                protocol: Some(protocol),
                ..CodexScript::response()
            }
        }

        fn pid(&self, name: &str) -> Option<Result<Pid, Vec<Pid>>> {
            let control = self.0.path();
            let recorded = fs::read_to_string(control.join(name)).ok()?;
            let pid = Pid::from_raw(recorded.parse().unwrap()).unwrap();
            let token = if name == "leader" {
                PathBuf::from(OsString::from_vec(
                    fs::read(control.join("leader-token")).unwrap(),
                ))
            } else {
                control.to_owned()
            };
            Some(step_host_pid(pid, &token))
        }

        async fn ready(&self, marker: &str) -> [Pid; 2] {
            wait_for_containment_marker(self.0.path(), marker, WATCHDOG).await;
            let pids = ["leader", "descendant"].map(|name| {
                self.pid(name).unwrap().unwrap_or_else(|matches| {
                    panic!("expected one host process for the Codex {name}, found {matches:?}")
                })
            });
            assert!(pids.into_iter().all(process_is_live), "{pids:?}");
            pids
        }

        async fn release(&self) {
            host_scaled_watchdog("release the runner's Codex stand-in", WATCHDOG, async {
                let mut release = tokio::net::unix::pipe::OpenOptions::new()
                    .open_sender(self.0.path().join("release"))
                    .unwrap();
                release.write_u8(1).await.unwrap();
            })
            .await;
        }
    }

    impl Drop for Processes {
        fn drop(&mut self) {
            // The runner owns the process group. Bound fixture lifetime if the
            // runner test fails before it reaches the normal cleanup assertions.
            for name in ["descendant", "leader"] {
                if let Some(Ok(pid)) = self.pid(name)
                    && process_is_live(pid)
                {
                    let _ = kill_process(pid, Signal::KILL);
                }
            }
        }
    }

    fn assert_quiescent(pids: [Pid; 2]) {
        for pid in pids {
            assert!(!process_is_live(pid), "Codex PID {pid:?} is still alive");
        }
    }

    #[tokio::test]
    async fn codex_success_contains_a_stubborn_descendant_and_frees_capacity() {
        let fixture = assignment(&[Harness::Codex], None);
        let processes = Processes::new();
        let script = processes.script(
            false,
            [
                CodexFrame::Hold,
                lead_notification(
                    "item/completed",
                    json!({"item": {"id": "response", "type": "agentMessage", "text": "done", "phase": "final_answer"}}),
                ),
                terminal("completed"),
                CodexFrame::Exit,
            ],
        );
        let harnesses = Harnesses::new(&ClaudeCodeScript::response(), &script);
        let mut session = harnesses.connect(&fixture).await;
        session.start(&fixture.offer).await;
        let pids = processes.ready("phase-reached").await;
        processes.release().await;
        session
            .expect(&fixture.offer, "artifact_result_register")
            .await;
        let finish = session.expect(&fixture.offer, "execution_finished").await;
        assert_quiescent(pids);
        let outcome = &finish["payload"]["outcome"];
        assert_eq!(outcome["outcome"], "succeeded", "{finish}");
        assert!(outcome.get("quiescenceFailure").is_none(), "{finish}");

        session.wait_for_idle().await;
        let mut next = fixture.offer.clone();
        next["messageId"] = "cmsg_01k0z6r1w8f4jy2m7q9v3x5ad1".into();
        next["payload"]["effectId"] = "eff_01k0z6r1w8f4jy2m7q9v3x5ad1".into();
        next["payload"]["assignmentId"] = "asn_01k0z6r1w8f4jy2m7q9v3x5ad1".into();
        next["payload"]["runId"] = "run_01k0z6r1w8f4jy2m7q9v3x5ad1".into();
        next["payload"]["attemptId"] = "atm_01k0z6r1w8f4jy2m7q9v3x5ad1".into();
        session
            .prepare_numbered(&next, time::Duration::minutes(15), 10)
            .await;
        session.expect(&next, "assignment_accepted").await;
        let release = effect(
            &next,
            "assignment_release",
            11,
            json!({"reason": "stale_or_invalid_acceptance"}),
        );
        session.socket.send_frame(&release).await;
        stop(&mut session).await;
    }

    #[tokio::test]
    async fn codex_failure_contains_a_stubborn_descendant_and_projects_a_safe_diagnostic() {
        let fixture = assignment(&[Harness::Codex], None);
        let processes = Processes::new();
        let error = json!({
            "message": format!("{PRIVATE_SENTINEL} /path token"),
            "codexErrorInfo": "unauthorized"
        });
        let script = processes.script(
            true,
            [
                CodexFrame::Hold,
                lead_notification("error", json!({"error": error, "willRetry": false})),
                json!({
                    "method": "turn/completed",
                    "params": {
                        "threadId": LEAD_THREAD,
                        "turn": {
                            "id": TURN_ID,
                            "items": [],
                            "status": "failed",
                            "error": error
                        }
                    }
                })
                .into(),
            ],
        );
        let harnesses = Harnesses::new(&ClaudeCodeScript::response(), &script);
        let mut session = harnesses.connect(&fixture).await;
        session.start(&fixture.offer).await;
        let pids = processes.ready("phase-reached").await;
        processes.release().await;
        let failed = expect_failed_step(&mut session, &fixture.offer, "codex").await;
        assert_quiescent(pids);
        assert_eq!(
            failed["payload"]["workflowEvent"]["detail"]["code"],
            "harness_failed"
        );
        let diagnostic = json!({"harnessError": "unauthorized", "harnessFailure": "model_error"});
        assert_eq!(failed["payload"]["diagnostic"], diagnostic, "{failed}");
        session
            .expect(&fixture.offer, "artifact_result_register")
            .await;
        let finish = session.expect(&fixture.offer, "execution_finished").await;
        assert_eq!(
            finish["payload"]["outcome"]["outcome"], "failed",
            "{finish}"
        );
        assert_eq!(finish["payload"]["diagnostic"], diagnostic, "{finish}");
        session.flush_observations().await;
        assert_frames_omit(&session, &[PRIVATE_SENTINEL]);
        stop(&mut session).await;
    }

    #[tokio::test]
    async fn shutdown_interrupts_codex_and_contains_a_stubborn_descendant() {
        let fixture = assignment(&[Harness::Codex], None);
        let processes = Processes::new();
        let script = processes.script(
            true,
            [
                // The runner answers only after it has read the start acknowledgement, so the
                // marker cannot precede the state in which a shutdown interrupts the turn.
                json!({
                    "id": "before-shutdown",
                    "method": APPROVAL,
                    "params": {"threadId": LEAD_THREAD, "turnId": TURN_ID, "itemId": "command"},
                })
                .into(),
                CodexFrame::ReadAnswers(1),
                CodexFrame::Mark(READY.to_owned()),
                CodexFrame::Interrupt(CodexInterrupt::Park),
            ],
        );
        let harnesses = Harnesses::new(&ClaudeCodeScript::response(), &script);
        let mut session = harnesses.connect(&fixture).await;
        session.start(&fixture.offer).await;
        let pids = processes.ready(READY).await;
        session.signal_stop();

        let cancellation = session
            .expect_matching(&fixture.offer, "execution_transition", |frame| {
                frame["payload"]["workflowEvent"]["eventType"] == "cancellation_accepted"
            })
            .await;
        assert_eq!(
            cancellation["payload"]["workflowEvent"]["reason"], "runner_shutdown",
            "{cancellation}",
        );
        for state in ["cancelling", "cancelled"] {
            let transition = session
                .expect_matching(&fixture.offer, "execution_transition", |frame| {
                    let event = &frame["payload"]["workflowEvent"];
                    event["eventType"] == "step_state_changed"
                        && event["stepId"] == "codex"
                        && event["to"] == state
                })
                .await;
            assert_eq!(
                transition["payload"]["workflowEvent"]["detail"]["code"], "runner_shutdown",
                "{transition}",
            );
        }
        let interruption = session
            .expect(&fixture.offer, "execution_interrupted")
            .await;
        assert_quiescent(pids);
        assert_eq!(
            interruption["payload"]["reason"], "graceful_shutdown",
            "{interruption}"
        );
        let codex = only_recorded_launch(harnesses.codex.launches());
        assert!(
            client_frames(&codex)
                .iter()
                .any(|frame| frame["method"] == "turn/interrupt")
        );
        session
            .expect(&fixture.offer, "workspace_retention_report")
            .await;
        assert_eq!(session.wait_for_exit().await.code(), Some(0));
    }
}
