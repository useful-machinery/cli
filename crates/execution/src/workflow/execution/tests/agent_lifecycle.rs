use super::*;
use crate::workflow::admission::{
    HarnessLoginOutcome, StepCredentialAnswer, StepCredentialIdentity, StepCredentialLease,
    StepCredentialObservation, StepCredentialOutcome, StepCredentialRequest,
    StepCredentialResolver,
};
use crate::workflow::agent::{CredentialFailure, CredentialFailureReason};
use crate::workflow::document::{IntegrationProvider, WaitKind};
use crate::workflow::runtime::{
    CredentialWaitOrigin, CredentialWaitRequirement, CredentialWaitStatus, CredentialWaitSubject,
    EnteredCredentialWait, EnteredWait,
};

#[tokio::test]
async fn committed_agent_steps_release_staging_while_a_dependent_step_runs() {
    with_watchdog(async {
        for (first_outputs, response) in [
            ("", None),
            (
                r#"    outputs:
      response:
        kind: text
        from: agent_response
"#,
                Some("captured response"),
            ),
        ] {
            let source = format!(
                r#"schemaVersion: 1
{AGENT_PROFILE}steps:
  first:
    kind: agent
    agent:
      profile: coding
      systemPrompt: prompt.md
      message:
        text:
          - file: prompt.md
{first_outputs}  second:
    kind: agent
    dependsOn: [first]
    agent:
      profile: coding
      systemPrompt: prompt.md
      message:
        text:
          - file: prompt.md
"#
            );
            let fixture = execution_fixture_with_source_files(
                &source,
                &[("prompt.md", b"complete each step")],
                ResolvedInputs::default(),
                EnvironmentSnapshot::default(),
                CancellationSource::new(),
                1,
                1024,
            );
            let (adapter, mut control) = scripted_agent_dispatcher();
            let agents = agent_runtime(&fixture, adapter);
            let (observer, _entries, mut observed) = RecordingObserver::new();
            let artifacts = fixture.artifacts.clone();
            let inputs = fixture.inputs.clone();
            let execution = tokio::spawn({
                let admitted = fixture.admitted.clone();
                async move {
                    execute_workflow(
                        admitted,
                        &artifacts,
                        &inputs,
                        &StepDiagnosticLog::default(),
                        agents,
                        TestClock,
                        observer,
                    )
                    .await
                }
            });

            let first = control.wait_until_started().await.unwrap();
            assert_eq!(first.identity().step(), "first");
            let first_staging = first.result_endpoint_directory().to_owned();
            first.control().start().await.unwrap();
            if let Some(response) = response {
                first
                    .control()
                    .propose(ScriptedAgentValue::Response(Arc::from(response)))
                    .await
                    .unwrap();
            }
            first.control().complete().await.unwrap();

            let second = control.wait_until_started().await.unwrap();
            assert_eq!(second.identity().step(), "second");
            second.control().start().await.unwrap();
            wait_for_step_transition(&mut observed, "second", StepStateKind::Running).await;

            assert!(!first_staging.exists());
            assert_eq!(fixture.agent_inputs.active_view_count(), 1);
            assert!(!execution.is_finished());

            second.control().complete().await.unwrap();
            assert_eq!(
                execution.await.unwrap().unwrap().outcome,
                RunOutcome::Succeeded
            );
            assert_eq!(fixture.agent_inputs.active_view_count(), 0);
        }
    })
    .await;
}

#[tokio::test]
async fn committed_agent_completion_wins_a_later_cancellation_before_delivery_finishes() {
    with_watchdog(async {
        let source = format!(
            r#"schemaVersion: 1
{AGENT_PROFILE}steps:
  complete:
    kind: agent
    agent:
      profile: coding
      systemPrompt: prompt.md
      message:
        text:
          - file: prompt.md
    outputs:
      response:
        kind: text
        from: agent_response
exports:
  response:
    ref: outputs.complete.response
"#
        );
        let cancellation = CancellationSource::new();
        let fixture = execution_fixture_with_source_files(
            &source,
            &[("prompt.md", b"complete")],
            ResolvedInputs::default(),
            EnvironmentSnapshot::default(),
            cancellation.clone(),
            1,
            1024,
        );
        let (adapter, mut control) = scripted_agent_dispatcher();
        let agents = agent_runtime(&fixture, adapter);
        let (observer, _entries, _observed, mut success_reached, release_success) =
            RecordingObserver::with_step_success_gate();
        let artifacts = fixture.artifacts.clone();
        let inputs = fixture.inputs.clone();
        let execution = tokio::spawn({
            let admitted = fixture.admitted.clone();
            async move {
                execute_workflow(
                    admitted,
                    &artifacts,
                    &inputs,
                    &StepDiagnosticLog::default(),
                    agents,
                    TestClock,
                    observer,
                )
                .await
            }
        });

        let started = control.wait_until_started().await.unwrap();
        started.control().start().await.unwrap();
        started
            .control()
            .propose(ScriptedAgentValue::Response(Arc::from("winner")))
            .await
            .unwrap();
        started.control().complete().await.unwrap();
        success_reached.recv().await.unwrap();
        assert!(cancellation.request_cancellation(CancellationReason::UserRequest));
        assert!(!execution.is_finished());
        release_success.send(true).unwrap();

        let result = execution.await.unwrap().unwrap();
        assert_eq!(result.outcome, RunOutcome::Succeeded);
        assert!(matches!(
            result.exports["response"],
            ExportValue::Available {
                output: CapturedValue::Text(ref value)
            } if value.as_ref() == "winner"
        ));
        assert_eq!(fixture.agent_inputs.active_view_count(), 0);
    })
    .await;
}

#[tokio::test]
async fn agent_failure_stops_pending_command_but_keeps_active_agent_outputs() {
    with_watchdog(async {
        let source = format!(
            r#"schemaVersion: 1
{AGENT_PROFILE}steps:
  aFail:
    kind: agent
    agent:
      profile: coding
      systemPrompt: prompt.md
      message:
        text:
          - file: prompt.md
  bCommit:
    kind: agent
    agent:
      profile: coding
      systemPrompt: prompt.md
      message:
        text:
          - file: prompt.md
    outputs:
      response:
        kind: text
        from: agent_response
      artifact:
        kind: file
        from: path
        path: retained.txt
        mediaType: text/plain
  cActive:
    kind: agent
    agent:
      profile: coding
      systemPrompt: prompt.md
      message:
        text:
          - file: prompt.md
  zStopped:
    kind: cmd
    dependsOn: [aFail]
    command:
      argv: ["/bin/true"]
exports:
  response:
    ref: outputs.bCommit.response
  artifact:
    ref: outputs.bCommit.artifact
"#
        );
        let cancellation = CancellationSource::new();
        let fixture = execution_fixture_with_source_files(
            &source,
            &[("prompt.md", b"execute")],
            ResolvedInputs::default(),
            EnvironmentSnapshot::default(),
            cancellation.clone(),
            3,
            1024,
        );
        fs::write(fixture.execution_root.join("retained.txt"), b"retained").unwrap();
        let (adapter, mut control) = scripted_agent_dispatcher();
        let agents = agent_runtime(&fixture, adapter);
        let (observer, _entries, mut observed) = RecordingObserver::new();
        let artifacts = fixture.artifacts.clone();
        let inputs = fixture.inputs.clone();
        let execution = tokio::spawn({
            let admitted = fixture.admitted.clone();
            async move {
                execute_workflow(
                    admitted,
                    &artifacts,
                    &inputs,
                    &StepDiagnosticLog::default(),
                    agents,
                    TestClock,
                    observer,
                )
                .await
            }
        });

        let first = control.wait_until_started().await.unwrap();
        let second = control.wait_until_started().await.unwrap();
        let third = control.wait_until_started().await.unwrap();
        let controls = BTreeMap::from([
            (first.identity().step().to_owned(), first.control().clone()),
            (
                second.identity().step().to_owned(),
                second.control().clone(),
            ),
            (third.identity().step().to_owned(), third.control().clone()),
        ]);
        assert_eq!(
            controls.keys().map(String::as_str).collect::<Vec<_>>(),
            ["aFail", "bCommit", "cActive"]
        );
        for control in controls.values() {
            control.start().await.unwrap();
        }
        controls["bCommit"]
            .propose(ScriptedAgentValue::Response(Arc::from("committed")))
            .await
            .unwrap();
        controls["bCommit"].complete().await.unwrap();
        wait_for_step_transition(&mut observed, "bCommit", StepStateKind::Succeeded).await;
        controls["aFail"]
            .fail(AgentFailureCause::HarnessFailed {
                detail: crate::workflow::agent::AgentHarnessFailureDetail::ModelError,
            })
            .await
            .unwrap();
        wait_for_step_transition(&mut observed, "aFail", StepStateKind::Failed).await;
        assert!(cancellation.request_cancellation(CancellationReason::RunnerShutdown));

        let result = execution.await.unwrap().unwrap();
        assert!(matches!(
            result.outcome,
            RunOutcome::Failed {
                later_cancellation: Some(CancellationReason::RunnerShutdown),
                ..
            }
        ));
        assert_eq!(
            result.steps["zStopped"],
            StepState::Blocked {
                detail: BlockedDetail::new([Prerequisite::control("aFail").unwrap()]).unwrap(),
            }
        );
        assert_eq!(
            result.steps["cActive"],
            StepState::Cancelled {
                detail: CancellationDetail::new(CancellationReason::RunnerShutdown),
            }
        );
        assert!(matches!(
            result.exports["response"],
            ExportValue::Available {
                output: CapturedValue::Text(_)
            }
        ));
        assert!(matches!(
            result.exports["artifact"],
            ExportValue::Available {
                output: CapturedValue::File(_)
            }
        ));
    })
    .await;
}

#[tokio::test]
async fn cancellation_discards_provisional_agent_value_and_waits_for_adapter_quiescence() {
    with_watchdog(async {
        let source = format!(
            r#"schemaVersion: 1
{AGENT_PROFILE}steps:
  active:
    kind: agent
    agent:
      profile: coding
      systemPrompt: prompt.md
      message:
        text:
          - file: prompt.md
    outputs:
      response:
        kind: text
        from: agent_response
      artifact:
        kind: file
        from: path
        path: side-effect.txt
        mediaType: text/plain
  pending:
    kind: cmd
    dependsOn: [active]
    command:
      argv: ["/bin/true"]
exports:
  response:
    ref: outputs.active.response
  artifact:
    ref: outputs.active.artifact
"#
        );
        let cancellation = CancellationSource::new();
        let fixture = execution_fixture_with_source_files(
            &source,
            &[("prompt.md", b"remain active")],
            ResolvedInputs::default(),
            EnvironmentSnapshot::default(),
            cancellation.clone(),
            1,
            1024,
        );
        let (adapter, mut control) = scripted_agent_dispatcher();
        let agents = agent_runtime(&fixture, adapter);
        let artifacts = fixture.artifacts.clone();
        let inputs = fixture.inputs.clone();
        let execution = tokio::spawn({
            let admitted = fixture.admitted.clone();
            async move {
                execute_workflow(
                    admitted,
                    &artifacts,
                    &inputs,
                    &StepDiagnosticLog::default(),
                    agents,
                    TestClock,
                    NoopExecutionObserver,
                )
                .await
            }
        });

        let started = control.wait_until_started().await.unwrap();
        started.control().start().await.unwrap();
        started
            .control()
            .propose(ScriptedAgentValue::Response(Arc::from("provisional")))
            .await
            .unwrap();
        let side_effect = fixture.execution_root.join("side-effect.txt");
        fs::write(&side_effect, b"ordinary filesystem side effect").unwrap();
        let mut barrier = started.control().block().unwrap();
        barrier.wait_until_blocked().await.unwrap();
        assert!(cancellation.request_cancellation(CancellationReason::UserRequest));
        assert!(!execution.is_finished());
        barrier.release().unwrap();

        let result = execution.await.unwrap().unwrap();
        assert_eq!(
            result.outcome,
            RunOutcome::Cancelled {
                reason: CancellationReason::UserRequest
            }
        );
        assert_eq!(
            result.steps["active"],
            StepState::Cancelled {
                detail: CancellationDetail::new(CancellationReason::UserRequest),
            }
        );
        assert_eq!(
            result.steps["pending"],
            StepState::Cancelled {
                detail: CancellationDetail::new(CancellationReason::UserRequest),
            }
        );
        assert!(matches!(
            result.exports["response"],
            ExportValue::Unavailable { .. }
        ));
        assert!(matches!(
            result.exports["artifact"],
            ExportValue::Unavailable { .. }
        ));
        assert_eq!(
            fs::read(side_effect).unwrap(),
            b"ordinary filesystem side effect",
            "cancellation must not roll back ordinary filesystem writes"
        );
        assert_eq!(fixture.artifacts.staged_artifact_count(), 0);
        assert_eq!(fixture.agent_inputs.active_view_count(), 0);
    })
    .await;
}

#[tokio::test]
async fn agent_step_in_an_established_workspace_is_not_dispatched() {
    with_watchdog(async {
        let source = agent_login_source("codex", "", "    workspace: new\n");
        let fixture = execution_fixture_with_source_files(
            &source,
            &[("prompt.md", b"start")],
            ResolvedInputs::default(),
            EnvironmentSnapshot::default(),
            CancellationSource::new(),
            1,
            1024,
        );
        let (adapter, mut control) = scripted_agent_dispatcher();
        let agents = agent_runtime(&fixture, adapter);
        let diagnostics = StepDiagnosticLog::default();
        let execution = execute_workflow(
            fixture.admitted,
            &fixture.artifacts,
            &fixture.inputs,
            &diagnostics,
            agents,
            TestClock,
            NoopExecutionObserver,
        );
        let (result, ()) = tokio::join!(execution, async {
            assert!(
                control.wait_until_started().await.is_err(),
                "agent dispatched"
            );
        });
        assert!(matches!(
            &result.unwrap().steps["task"], StepState::Failed { detail }
                if detail.phase == FailurePhase::Start
                    && detail.code == FailureCode::WorkingDirectoryUnavailable
        ));
    })
    .await;
}

#[tokio::test]
async fn harness_start_failure_is_a_start_failure() {
    with_watchdog(async {
        let source = format!(
            r#"schemaVersion: 1
{AGENT_PROFILE}steps:
  task:
    kind: agent
    agent:
      profile: coding
      systemPrompt: prompt.md
      message:
        text:
          - file: prompt.md
"#
        );
        let fixture = execution_fixture_with_source_files(
            &source,
            &[("prompt.md", b"start")],
            ResolvedInputs::default(),
            EnvironmentSnapshot::default(),
            CancellationSource::new(),
            1,
            1024,
        );
        let (adapter, mut control) = scripted_agent_dispatcher();
        let agents = agent_runtime(&fixture, adapter);
        let artifacts = fixture.artifacts.clone();
        let inputs = fixture.inputs.clone();
        let execution = tokio::spawn({
            let admitted = fixture.admitted.clone();
            async move {
                execute_workflow(
                    admitted,
                    &artifacts,
                    &inputs,
                    &StepDiagnosticLog::default(),
                    agents,
                    TestClock,
                    NoopExecutionObserver,
                )
                .await
            }
        });

        let started = control.wait_until_started().await.unwrap();
        started
            .control()
            .fail(AgentFailureCause::start_failure(
                "launch preparation",
                "unavailable",
            ))
            .await
            .unwrap();

        let result = execution.await.unwrap().unwrap();
        assert!(
            matches!(
                &result.steps["task"],
                StepState::Failed { detail }
                    if detail.phase == FailurePhase::Start
                        && detail.code == FailureCode::HarnessStartFailed
            ),
            "a pre-start harness failure must not transition the step through running: {:?}",
            result.steps["task"]
        );
    })
    .await;
}

/// A workflow whose `task` is an agent step of the harness `kind`, with `root` and the
/// step's own `environmentPassthrough` lines.
fn agent_login_source(kind: &str, root: &str, step: &str) -> String {
    let config = match kind {
        "codex" => "        model: gpt-5.4\n        effort: xhigh\n",
        _ => "        model: claude-opus-4-1\n        effort: xhigh\n",
    };
    format!(
        "schemaVersion: 1\n{root}agentProfiles:\n  coding:\n    harness:\n      kind: {kind}\n      config:\n{config}steps:\n  task:\n    kind: agent\n{step}    agent:\n      profile: coding\n      systemPrompt: prompt.md\n      message:\n        text:\n          - file: prompt.md\n"
    )
}

/// Supplies native login leases, or with `is_key` an API key for each coding agent, and
/// records the requests, the harness observations and the leases the runtime released.
#[derive(Default)]
struct RecordingLoginResolver {
    requests: Mutex<Vec<StepCredentialRequest>>,
    observations: Mutex<Vec<StepCredentialObservation>>,
    released: Mutex<Vec<(String, Option<HarnessLoginOutcome>)>>,
    is_key: bool,
}

fn test_key_identity() -> StepCredentialIdentity {
    StepCredentialIdentity::Key {
        id: "credential-id".into(),
        version: 2,
    }
}

impl StepCredentialResolver for RecordingLoginResolver {
    fn resolve(&self, request: StepCredentialRequest) -> std::io::Result<StepCredentialAnswer> {
        self.requests.lock().unwrap().push(request.clone());
        let mut answer = StepCredentialAnswer::default();
        if self.is_key {
            answer.environment = [
                ("CODEX_HOME".into(), "/credentials/codex-key".into()),
                ("ANTHROPIC_API_KEY".into(), "claude-key".into()),
            ]
            .into();
            for requirement in &request.requirements {
                answer
                    .identities
                    .insert(requirement.provider, test_key_identity());
                answer
                    .outcomes
                    .insert(requirement.provider, StepCredentialOutcome::Met);
            }
            return Ok(answer);
        }
        for requirement in request.requirements {
            for variable in requirement.provider.environment_names() {
                if let Some((_, value)) =
                    LOGIN_ENVIRONMENT.iter().find(|(name, _)| name == variable)
                {
                    answer
                        .environment
                        .insert((*variable).into(), (*value).into());
                    answer.leases.push(StepCredentialLease {
                        id: (*variable).to_owned(),
                        variable: (*variable).to_owned(),
                    });
                    answer
                        .outcomes
                        .insert(requirement.provider, StepCredentialOutcome::Met);
                }
            }
        }
        Ok(answer)
    }

    fn release(
        &self,
        lease: StepCredentialLease,
        outcome: Option<HarnessLoginOutcome>,
    ) -> std::io::Result<()> {
        self.released
            .lock()
            .unwrap()
            .push((lease.variable, outcome));
        Ok(())
    }

    fn observe(&self, observation: StepCredentialObservation) -> bool {
        self.observations.lock().unwrap().push(observation);
        self.is_key
    }
}

/// How the scripted harness ends the workflow's one agent invocation.
enum ScriptedEnd {
    Complete,
    Fail(AgentFailureCause),
    Cancel,
}

fn harness_error(class: &str) -> AgentFailureCause {
    harness_error_with_reset(class, None)
}

fn harness_error_with_reset(class: &str, resets_at: Option<u64>) -> AgentFailureCause {
    use crate::workflow::agent::{
        AgentHarnessFailureDetail, CanonicalHarnessFailure, HarnessFailureDiagnostic,
    };
    AgentFailureCause::HarnessFailed {
        detail: AgentHarnessFailureDetail::Classified {
            canonical: CanonicalHarnessFailure::ModelError,
            diagnostic: HarnessFailureDiagnostic::from_code(class, Some(401))
                .with_limit_reset(resets_at),
        },
    }
}

/// Runs `source` from `environment`, with a recording step credential resolver in the
/// execution context, and returns the run outcome and its released leases.
async fn observed_harness_logins(
    source: &str,
    environment: &[(&str, &str)],
    end: ScriptedEnd,
) -> (RunOutcome, Vec<(String, Option<HarnessLoginOutcome>)>) {
    observed_harness_outcome(
        source,
        environment,
        Arc::new(RecordingLoginResolver::default()),
        end,
    )
    .await
}

/// Runs `source` from `environment` with `resolver` in the execution context, and returns
/// the run outcome and the leases the resolver saw released.
async fn observed_harness_outcome(
    source: &str,
    environment: &[(&str, &str)],
    resolver: Arc<RecordingLoginResolver>,
    end: ScriptedEnd,
) -> (RunOutcome, Vec<(String, Option<HarnessLoginOutcome>)>) {
    let cancellation = CancellationSource::new();
    let fixture = execution_fixture_with_context(
        source,
        &[("prompt.md", b"start")],
        ResolvedInputs::default(),
        |execution_root| {
            let context = fixture_execution_context(
                execution_root,
                EnvironmentSnapshot::new(environment.iter().copied()),
                cancellation.clone(),
                1,
                1024,
            );
            context.with_step_credentials(resolver.clone())
        },
    );
    let (adapter, mut control) = scripted_agent_dispatcher();
    let agents = agent_runtime(&fixture, adapter);
    let artifacts = fixture.artifacts.clone();
    let inputs = fixture.inputs.clone();
    let execution = tokio::spawn({
        let admitted = fixture.admitted.clone();
        async move {
            execute_workflow(
                admitted,
                &artifacts,
                &inputs,
                &StepDiagnosticLog::default(),
                agents,
                TestClock,
                NoopExecutionObserver,
            )
            .await
        }
    });
    let started = control.wait_until_started().await.unwrap();
    started.control().start().await.unwrap();
    match end {
        ScriptedEnd::Complete => started.control().complete().await.unwrap(),
        ScriptedEnd::Fail(cause) => started.control().fail(cause).await.unwrap(),
        ScriptedEnd::Cancel => {
            assert!(cancellation.request_cancellation(CancellationReason::UserRequest));
        }
    }
    let outcome = execution.await.unwrap().unwrap().outcome;
    let observed = resolver.released.lock().unwrap().clone();
    (outcome, observed)
}

const LOGIN_ENVIRONMENT: &[(&str, &str)] = &[
    ("PATH", "/bin:/usr/bin"),
    ("CODEX_HOME", "/logins/codex"),
    ("CLAUDE_CONFIG_DIR", "/logins/claude"),
];

#[tokio::test]
async fn a_coding_agent_reports_credential_failures_to_the_step_resolver() {
    with_watchdog(async {
        for (kind, provider, passthrough) in [
            (
                "claude_code",
                IntegrationProvider::ClaudeCode,
                "environmentPassthrough: [ANTHROPIC_API_KEY]\n",
            ),
            (
                "codex",
                IntegrationProvider::Codex,
                "environmentPassthrough: [CODEX_HOME]\n",
            ),
        ] {
            let source = agent_login_source(kind, passthrough, "");
            let reset = Some(1_800_000_000);
            for (class, resets_at, expected) in [
                ("unauthorized", None, Some(HarnessLoginOutcome::Refused)),
                (
                    "usage_limit_exceeded",
                    reset,
                    Some(HarnessLoginOutcome::Exhausted { resets_at: reset }),
                ),
                (
                    "billing_error",
                    None,
                    Some(HarnessLoginOutcome::Exhausted { resets_at: None }),
                ),
                ("rate_limited", reset, None),
            ] {
                let resolver = Arc::new(RecordingLoginResolver {
                    is_key: true,
                    ..RecordingLoginResolver::default()
                });
                let (outcome, _) = observed_harness_outcome(
                    &source,
                    LOGIN_ENVIRONMENT,
                    resolver.clone(),
                    ScriptedEnd::Fail(harness_error_with_reset(class, resets_at)),
                )
                .await;

                match class {
                    "billing_error" => assert!(
                        matches!(&outcome, RunOutcome::Failed { .. }),
                        "{kind} {class}: {outcome:?}"
                    ),
                    _ => assert!(
                        matches!(&outcome, RunOutcome::Waiting { wait }
                            if matches!(wait.credential.as_deref(),
                                Some(EnteredCredentialWait {
                                    requirements,
                                    origin: CredentialWaitOrigin::Failed(Some(pick)),
                                }) if matches!(requirements.as_slice(), [
                                    CredentialWaitRequirement {
                                        subject: CredentialWaitSubject::Provider(picked_provider),
                                        status: CredentialWaitStatus::Unmet { .. },
                                    }
                                ] if *picked_provider == provider) && pick.identity == test_key_identity())),
                        "{kind} {class}: {outcome:?}"
                    ),
                }
                let requests = resolver.requests.lock().unwrap();
                let [request] = requests.as_slice() else {
                    panic!("expected one credential request, got {requests:?}");
                };
                assert_eq!(request.workflow_path, "workflow.yaml");
                assert_eq!(request.step, "task");
                assert_eq!(request.requirements[0].provider, provider);
                let observations: Vec<_> = expected
                    .into_iter()
                    .map(|outcome| StepCredentialObservation {
                        workflow_path: request.workflow_path.clone(),
                        step: request.step.clone(),
                        provider,
                        identity: Some(test_key_identity()),
                        outcome,
                    })
                    .collect();
                assert_eq!(
                    resolver.observations.lock().unwrap().as_slice(),
                    observations,
                    "{kind} {class}",
                );
            }
        }
    })
    .await;
}

#[tokio::test]
async fn a_resolved_native_login_keeps_its_acceptance_observation() {
    with_watchdog(async {
        let source = agent_login_source("codex", "environmentPassthrough: [CODEX_HOME]\n", "");
        let resolver = Arc::new(RecordingLoginResolver::default());
        let (outcome, released) = observed_harness_outcome(
            &source,
            LOGIN_ENVIRONMENT,
            resolver.clone(),
            ScriptedEnd::Complete,
        )
        .await;

        assert_eq!(outcome, RunOutcome::Succeeded);
        assert_eq!(
            resolver.observations.lock().unwrap().as_slice(),
            [StepCredentialObservation {
                workflow_path: "workflow.yaml".into(),
                step: "task".into(),
                provider: IntegrationProvider::Codex,
                identity: None,
                outcome: HarnessLoginOutcome::Accepted,
            }]
        );
        assert_eq!(
            released,
            [("CODEX_HOME".to_owned(), Some(HarnessLoginOutcome::Accepted))]
        );
    })
    .await;
}

#[tokio::test]
async fn a_coding_agent_reports_nothing_if_only_another_provider_was_requested() {
    with_watchdog(async {
        let source = agent_login_source(
            "codex",
            "environmentPassthrough: [ANTHROPIC_API_KEY, CODEX_HOME]\n",
            "    environmentPassthrough: [ANTHROPIC_API_KEY]\n",
        );
        let resolver = Arc::new(RecordingLoginResolver::default());
        observed_harness_outcome(
            &source,
            LOGIN_ENVIRONMENT,
            resolver.clone(),
            ScriptedEnd::Fail(harness_error("unauthorized")),
        )
        .await;

        let requests = resolver.requests.lock().unwrap();
        assert_eq!(requests.len(), 1);
        let [requirement] = requests[0].requirements.as_slice() else {
            panic!("expected only the Claude Code requirement, got {requests:?}");
        };
        assert_eq!(requirement.provider, IntegrationProvider::ClaudeCode);
        assert!(resolver.observations.lock().unwrap().is_empty());
    })
    .await;
}

#[tokio::test]
async fn a_codex_step_that_received_its_login_reports_only_acceptance_or_refusal() {
    with_watchdog(async {
        let source = agent_login_source("codex", "environmentPassthrough: [CODEX_HOME]\n", "");
        let accepted =
            observed_harness_logins(&source, LOGIN_ENVIRONMENT, ScriptedEnd::Complete).await;
        assert_eq!(accepted.0, RunOutcome::Succeeded);
        assert_eq!(
            accepted.1,
            [("CODEX_HOME".to_owned(), Some(HarnessLoginOutcome::Accepted))]
        );

        let refused = observed_harness_logins(
            &source,
            LOGIN_ENVIRONMENT,
            ScriptedEnd::Fail(harness_error("unauthorized")),
        )
        .await;
        assert!(matches!(
            refused.0,
            RunOutcome::Waiting {
                wait: EnteredWait {
                    kind: WaitKind::Credential,
                    credential,
                    ..
                }
            } if matches!(
                credential.as_deref(),
                Some(EnteredCredentialWait {
                    requirements,
                    origin: CredentialWaitOrigin::Failed(None),
                }) if matches!(requirements.as_slice(), [CredentialWaitRequirement {
                    subject: CredentialWaitSubject::Provider(IntegrationProvider::Codex),
                    status: CredentialWaitStatus::Unmet {
                        failure: CredentialFailure {
                            reason: CredentialFailureReason::Refused,
                            ..
                        },
                        ..
                    },
                }])
            )
        ));
        assert_eq!(
            refused.1,
            [("CODEX_HOME".to_owned(), Some(HarnessLoginOutcome::Refused))]
        );

        for (label, end) in [
            (
                "rate_limited",
                ScriptedEnd::Fail(harness_error("rate_limited")),
            ),
            (
                "harness_protocol_failed",
                ScriptedEnd::Fail(AgentFailureCause::HarnessProtocolFailed),
            ),
            ("cancelled", ScriptedEnd::Cancel),
        ] {
            let (outcome, observed) =
                observed_harness_logins(&source, LOGIN_ENVIRONMENT, end).await;
            assert_ne!(outcome, RunOutcome::Succeeded, "{label}");
            assert_eq!(observed, [("CODEX_HOME".to_owned(), None)], "{label}");
        }
    })
    .await;
}

#[tokio::test]
async fn a_step_whose_environment_omits_its_login_reports_nothing() {
    with_watchdog(async {
        for (root, step) in [
            ("", ""),
            (
                "environmentPassthrough: [CODEX_HOME]\n",
                "    environmentPassthrough: []\n",
            ),
        ] {
            let source = agent_login_source("codex", root, step);
            for end in [
                ScriptedEnd::Complete,
                ScriptedEnd::Fail(harness_error("unauthorized")),
            ] {
                let (_, observed) = observed_harness_logins(&source, LOGIN_ENVIRONMENT, end).await;
                assert_eq!(observed, [], "{root:?} {step:?}");
            }
        }
    })
    .await;
}

#[tokio::test]
async fn a_claude_code_step_reports_its_own_login_variable_only() {
    with_watchdog(async {
        let source = agent_login_source(
            "claude_code",
            "environmentPassthrough: [CODEX_HOME, CLAUDE_CONFIG_DIR]\n",
            "",
        );
        let (_, accepted) =
            observed_harness_logins(&source, LOGIN_ENVIRONMENT, ScriptedEnd::Complete).await;
        assert_eq!(
            accepted,
            [
                (
                    "CLAUDE_CONFIG_DIR".to_owned(),
                    Some(HarnessLoginOutcome::Accepted)
                ),
                ("CODEX_HOME".to_owned(), None),
            ]
        );
        let (_, refused) = observed_harness_logins(
            &source,
            LOGIN_ENVIRONMENT,
            ScriptedEnd::Fail(harness_error("authentication_error")),
        )
        .await;
        assert_eq!(
            refused,
            [
                (
                    "CLAUDE_CONFIG_DIR".to_owned(),
                    Some(HarnessLoginOutcome::Refused)
                ),
                ("CODEX_HOME".to_owned(), None),
            ]
        );
    })
    .await;
}

#[tokio::test]
async fn a_claude_code_limit_reports_exhaustion_with_the_reset_if_known() {
    with_watchdog(async {
        let source = agent_login_source(
            "claude_code",
            "environmentPassthrough: [CLAUDE_CONFIG_DIR]\n",
            "",
        );
        for (class, resets_at, exhausted) in [
            ("usage_limit_exceeded", Some(1_794_445_200), true),
            ("usage_limit_exceeded", None, true),
            ("rate_limited", None, false),
        ] {
            let (_, observed) = observed_harness_logins(
                &source,
                LOGIN_ENVIRONMENT,
                ScriptedEnd::Fail(harness_error_with_reset(class, resets_at)),
            )
            .await;
            assert_eq!(observed.len(), 1);
            assert_eq!(observed[0].0, "CLAUDE_CONFIG_DIR");
            assert_eq!(
                observed[0].1,
                exhausted.then_some(HarnessLoginOutcome::Exhausted { resets_at }),
                "{class} {resets_at:?}"
            );
        }
    })
    .await;
}
