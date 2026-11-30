use super::*;

impl ExecutionJob {
    pub(super) async fn run_workflow(
        &mut self,
        mut admitted: AdmittedWorkflow,
        view: AssignmentRunView,
        assignment_id: &str,
        attempt_id: &str,
        run_id: &str,
    ) -> ExecutionCompletion {
        let post_stop_fence = PostStopFence::with_workflow_git(self.accepted.workflow_git.clone());
        let cancellation = admitted.execution().cancellation().source().clone();
        if let Err(completion) = self
            .ensure_execution_authority(&post_stop_fence, assignment_id, attempt_id)
            .await
        {
            return completion;
        }
        if self
            .enqueue(assignment_id, attempt_id, ExecutionReport::Started)
            .is_none()
        {
            return self.abort_retained(assignment_id, attempt_id, 0, "runner_internal_failure");
        }
        if let Err(completion) = self
            .wait_for_start_authority(&cancellation, &post_stop_fence, assignment_id, attempt_id)
            .await
        {
            return completion;
        }
        if !self.activate_workflow_git().await
            && cancellation.cancellation_reason() != Some(CancellationReason::RunnerShutdown)
        {
            return self.execution_environment_lost(
                assignment_id,
                attempt_id,
                "workflow_git_activation_failed",
                "workflow_git_activation",
            );
        }
        if let Err(completion) = self
            .ensure_execution_authority(&post_stop_fence, assignment_id, attempt_id)
            .await
        {
            return completion;
        }
        let initial_authority = self.authority_updates.borrow().clone();
        let initial_wait = match self
            .lease_clock
            .start_wait(initial_authority.renewal_request)
        {
            Ok(wait) => wait,
            Err(error) => {
                self.lease_clock_failure(error);
                return self
                    .fail_before_execution(&post_stop_fence, assignment_id, attempt_id)
                    .await;
            }
        };
        let artifacts = match self.stage_or_abort(
            ArtifactStaging::create(admitted.execution(), &self.accepted.root.private),
            artifact_staging_cause,
            "artifact_staging",
            assignment_id,
            attempt_id,
        ) {
            Ok(staging) => staging,
            Err(completion) => return *completion,
        };
        let inputs = match self.stage_or_abort(
            InputStaging::create(admitted.execution(), &self.accepted.root.private),
            input_staging_cause,
            "input_staging",
            assignment_id,
            attempt_id,
        ) {
            Ok(staging) => staging,
            Err(completion) => return *completion,
        };
        let recovery_agent_steps: BTreeSet<String> = admitted
            .workflow()
            .definition
            .recoveries
            .iter()
            .filter_map(|(step, recovery)| {
                recovery.as_ref().and_then(|recovery| {
                    matches!(
                        recovery.handler,
                        Some(ValidatedRecoveryHandler::Agent { .. })
                    )
                    .then(|| step.clone())
                })
            })
            .collect();
        let agent_staging = if !admitted.requires_agent_runtime() {
            None
        } else {
            match AgentInputStaging::create(admitted.execution(), &self.accepted.root.private) {
                Ok(staging) => Some(PreserveOnDrop::new(staging)),
                Err(error) => {
                    return self.execution_environment_lost(
                        assignment_id,
                        attempt_id,
                        agent_input_staging_cause(error),
                        "agent_input_staging",
                    );
                }
            }
        };

        let agent_diagnostic_sessions = if agent_staging.is_some() {
            let attempt_handle = match std::fs::File::open(&self.accepted.root.private) {
                Ok(handle) => OwnedFd::from(handle),
                Err(error) => {
                    return self.execution_environment_lost(
                        assignment_id,
                        attempt_id,
                        diagnostic_open_cause(&error),
                        "diagnostic_sessions",
                    );
                }
            };
            match AgentDiagnosticSessionStore::create_transient(
                &attempt_handle,
                &self.accepted.root.private,
            ) {
                Ok(sessions) => Some(sessions),
                Err(_) => {
                    return self.execution_environment_lost(
                        assignment_id,
                        attempt_id,
                        "diagnostic_session_creation_failed",
                        "diagnostic_sessions",
                    );
                }
            }
        } else {
            None
        };

        if let Err(completion) = self
            .ensure_execution_authority(&post_stop_fence, assignment_id, attempt_id)
            .await
        {
            return completion;
        }
        self.run_event.enter(RunPhase::Execution);
        view.mark_execution_started();

        let started_at = RunnerExecutionClock.now();
        let diagnostics = StepDiagnosticLog::default();
        let accounting = InvocationAccountingLog::default();
        let observer = RunnerExecutionObserver::new(
            assignment_id.to_owned(),
            attempt_id.to_owned(),
            self.accepted.transition_budget,
            self.outbox.clone(),
            post_stop_fence.clone(),
            cancellation.clone(),
            RunnerInvocationEvidence {
                diagnostics: diagnostics.clone(),
                accounting: accounting.clone(),
                agent_steps: admitted.agent_steps().keys().cloned().collect(),
                recovery_agent_steps,
            },
            self.run_event.clone(),
        );
        // The engine and the agent dispatcher feed the run's view only after the runner's
        // observer; the runner's observer alone answers for the run.
        let viewed = ObserverThenView::new(observer.clone(), view.clone());
        let process_guard_registry = self
            .accepted
            .process_guards
            .registry(self.accepted.guard_processes);
        let seed = if let Some(continuation) = &self.accepted.continuation {
            let admitted = admitted.clone();
            let artifacts = artifacts.clone();
            let roots = self.accepted.root.retained_private_roots.clone();
            let prior_id = continuation.prior_attempt_id.clone();
            let prior_number = self.accepted.attempt_number.saturating_sub(1);
            let inherited = continuation.inherited_steps.clone();
            let reexecuted = continuation.reexecuted_steps.clone();
            match tokio::task::spawn_blocking(move || {
                load_cloud_continuation_seed(
                    &admitted,
                    &artifacts,
                    &roots,
                    &prior_id,
                    prior_number,
                    &inherited,
                    &reexecuted,
                )
            })
            .await
            {
                Ok(Ok(seed)) => Some(seed),
                _ => {
                    self.run_event.leave(PhaseEnd::Failed);
                    return self.execution_environment_lost(
                        assignment_id,
                        attempt_id,
                        "continuation_inherited_evidence_unavailable",
                        "continuation_execution",
                    );
                }
            }
        } else {
            None
        };
        // The context belongs to the admitted execution environment, not to
        // the source workflow or a caller-provided variable. Create it before
        // any step, recovery handler or finalizer can start.
        let start = match seed {
            Some(seed) => {
                let record = match self.continuation_record() {
                    Ok(Some(record)) => record,
                    _ => {
                        self.run_event.leave(PhaseEnd::Failed);
                        return self.execution_environment_lost(
                            assignment_id,
                            attempt_id,
                            "continuation_context_invalid",
                            "continuation_execution",
                        );
                    }
                };
                let bound_admitted = admitted.clone();
                let private = self.accepted.root.private.path().to_path_buf();
                let prior = self.accepted.continuation.as_ref().and_then(|offer| {
                    self.accepted
                        .root
                        .retained_private_roots
                        .get(&offer.prior_attempt_id)
                        .map(|path| {
                            (
                                path.clone(),
                                offer.prior_attempt_id.clone(),
                                self.accepted.attempt_number.saturating_sub(1),
                            )
                        })
                });
                let bound = tokio::task::spawn_blocking(move || {
                    let admitted = useful_execution::bind_cloud_continuation_context(
                        bound_admitted,
                        &private,
                        &record,
                        prior
                            .as_ref()
                            .map(|(path, id, number)| (path.as_path(), id.as_str(), *number)),
                    )?;
                    Ok::<_, useful_execution::LocalRunDirectoryError>((admitted, seed))
                })
                .await;
                let (rebound, seed) = match bound {
                    Ok(Ok(bound)) => bound,
                    _ => {
                        self.run_event.leave(PhaseEnd::Failed);
                        return self.execution_environment_lost(
                            assignment_id,
                            attempt_id,
                            "continuation_context_unavailable",
                            "continuation_execution",
                        );
                    }
                };
                admitted = rebound;
                view.observe_seed(&seed);
                WorkflowExecutionStart::seeded(process_guard_registry, seed)
            }
            None => WorkflowExecutionStart::initial(process_guard_registry),
        };
        let mut start = start
            .with_finalization_identity(run_id.to_owned(), attempt_id.to_owned())
            .with_start_gate(Arc::clone(&self.start_gate));
        if let Some(fence) = &self.step_fence {
            start = start.with_step_fence(Arc::clone(fence));
        }
        let cloud_commit = CloudStepCommitPort::new(
            self.accepted.root.private.path().to_path_buf(),
            attempt_id.to_owned(),
            self.accepted.attempt_number,
            artifacts.clone(),
            self.accepted.continuation.as_ref().and_then(|offer| {
                self.accepted
                    .root
                    .retained_private_roots
                    .get(&offer.prior_attempt_id)
                    .map(|path| {
                        (
                            path.clone(),
                            offer.prior_attempt_id.clone(),
                            self.accepted.attempt_number.saturating_sub(1),
                        )
                    })
            }),
        );
        let execution = if let (Some(agent_staging), Some(diagnostic_sessions)) =
            (&agent_staging, agent_diagnostic_sessions)
        {
            let maximum_log_bytes = admitted.execution().limits().maximum_step_log_bytes();
            let dispatcher = production_agent_dispatcher(
                diagnostics.clone(),
                maximum_log_bytes,
                RunnerExecutionClock,
                viewed.clone(),
                &self.accepted.execution_version,
            );
            let dispatcher = match dispatcher {
                Ok(dispatcher) => dispatcher,
                Err(error) => {
                    let cause = dispatcher_cause(&error);
                    self.run_event.leave(PhaseEnd::Failed);
                    self.collapse("runner_internal_failure", cause, "harness_start");
                    return self.abort_retained(
                        assignment_id,
                        attempt_id,
                        observer.last_sequence(),
                        "runner_internal_failure",
                    );
                }
            };
            let agents = AgentExecution::enabled_with_accounting(
                WorkflowRunId::from(Arc::from(run_id)),
                (**agent_staging).clone(),
                diagnostic_sessions,
                dispatcher,
                accounting.clone(),
            );
            // Enabled and disabled execution carry distinct static dispatcher types;
            // keeping each engine call explicit avoids a dynamic adapter boundary.
            // The engine future is heap-pinned here, before the wrappers take it:
            // `run_under_lease` and `mark_engine_terminal` each keep the future they are
            // given in their own state, so held inline it would be copied once per wrapper
            // into the frames above the engine. A pin inside either wrapper would leave the
            // full future in that wrapper's unresumed state.
            mark_engine_terminal(
                run_under_lease(
                    Box::pin(execute_workflow(
                        admitted.clone(),
                        &artifacts,
                        &inputs,
                        &diagnostics,
                        agents,
                        RunnerExecutionClock,
                        cloud_commit,
                        viewed.clone(),
                        start,
                    )),
                    &self.lease_loss,
                    &self.lease_clock,
                    self.authority_updates.clone(),
                    self.infrastructure_interruption.clone(),
                    Some((initial_authority.sequence, initial_wait)),
                    &self.causal_lease,
                    &self.outbox,
                    assignment_id,
                    attempt_id,
                    &post_stop_fence,
                    &self.accepted.process_guards,
                ),
                Arc::clone(&self.engine_terminal),
            )
            .await
        } else {
            // See the enabled branch: the no-agent dispatcher is intentionally a different type,
            // and its engine future is heap-pinned for the same reason.
            mark_engine_terminal(
                run_under_lease(
                    Box::pin(execute_workflow(
                        admitted.clone(),
                        &artifacts,
                        &inputs,
                        &diagnostics,
                        AgentExecution::disabled(),
                        RunnerExecutionClock,
                        cloud_commit,
                        viewed.clone(),
                        start,
                    )),
                    &self.lease_loss,
                    &self.lease_clock,
                    self.authority_updates.clone(),
                    self.infrastructure_interruption.clone(),
                    Some((initial_authority.sequence, initial_wait)),
                    &self.causal_lease,
                    &self.outbox,
                    assignment_id,
                    attempt_id,
                    &post_stop_fence,
                    &self.accepted.process_guards,
                ),
                Arc::clone(&self.engine_terminal),
            )
            .await
        };
        if let Some(workflow_git) = &self.accepted.workflow_git {
            workflow_git.disable();
        }

        let phase_end = match &execution {
            LeaseExecution::Completed {
                output: Ok(result), ..
            } => match &result.outcome {
                RunOutcome::Succeeded => PhaseEnd::Succeeded,
                RunOutcome::Failed { .. } => PhaseEnd::Failed,
                RunOutcome::Cancelled {
                    reason: CancellationReason::ExecutionLeaseExpired,
                } => self
                    .lease_loss
                    .reason()
                    .map_or(PhaseEnd::TimedOut, PhaseEnd::LeaseLost),
                RunOutcome::Cancelled { .. } => PhaseEnd::Cancelled,
                // Cloud admission refuses `workflow` steps, so no runner attempt waits or
                // continues.
                RunOutcome::Waiting { .. } | RunOutcome::Continued { .. } => PhaseEnd::Failed,
            },
            LeaseExecution::Completed { output: Err(_), .. }
            | LeaseExecution::LeaseClockFailed { .. } => PhaseEnd::Failed,
            LeaseExecution::ContainmentDeadline => PhaseEnd::TimedOut,
        };
        let (result, infrastructure_interruption) = match execution {
            LeaseExecution::Completed {
                output: Ok(result),
                infrastructure_interruption,
            } => (result, infrastructure_interruption),
            LeaseExecution::Completed {
                output: Err(error), ..
            } => {
                self.run_event.leave(phase_end);
                self.collapse(
                    "runner_internal_failure",
                    coordination_cause(error),
                    "harness_execution",
                );
                return self
                    .abort_unless_fenced(
                        &post_stop_fence,
                        assignment_id,
                        attempt_id,
                        observer.last_sequence(),
                        "runner_internal_failure",
                    )
                    .await;
            }
            LeaseExecution::ContainmentDeadline => {
                self.run_event.leave(phase_end);
                return ExecutionCompletion::fenced(None);
            }
            LeaseExecution::LeaseClockFailed { quiescent, error } => {
                self.run_event.leave(phase_end);
                self.lease_clock_failure(error);
                let report = quiescent.then(|| {
                    self.abort(
                        assignment_id,
                        attempt_id,
                        observer.last_sequence(),
                        "runner_internal_failure",
                    )
                });
                return ExecutionCompletion::lease_clock_failed(report.flatten());
            }
        };
        if let Some(fault) = observer.fault() {
            self.run_event.leave(PhaseEnd::Failed);
            self.collapse(
                "runner_internal_failure",
                fault.cause(),
                "harness_execution",
            );
            return self
                .abort_unless_fenced(
                    &post_stop_fence,
                    assignment_id,
                    attempt_id,
                    observer.last_sequence(),
                    "runner_internal_failure",
                )
                .await;
        }
        self.run_event.leave(phase_end);
        let last_sequence = observer.last_sequence();
        let has_finalizers = !admitted.workflow().definition.finalizers.is_empty();
        let inconsistency = if last_sequence == 0 {
            Some("terminal_sequence_missing")
        } else if observer.terminal_sequence() != Some(last_sequence) {
            Some("terminal_sequence_mismatch")
        } else if !terminal_result_agrees(observer.terminal_state().as_ref(), &result.outcome) {
            Some("terminal_outcome_mismatch")
        } else if observer.force_abort() != result.force_abort {
            Some("force_abort_mismatch")
        } else if has_finalizers != result.finalization_summary.is_some() {
            Some("finalization_shape_mismatch")
        } else {
            None
        };
        if let Some(cause) = inconsistency {
            self.collapse("engine_result_inconsistent", cause, "harness_execution");
            return self
                .abort_unless_fenced(
                    &post_stop_fence,
                    assignment_id,
                    attempt_id,
                    last_sequence,
                    "engine_result_inconsistent",
                )
                .await;
        }

        // Preserve private step outputs (including unexported ones) independently
        // of the portable result. The next attempt can be offered before any
        // artifact upload is complete.
        let retain = tokio::task::spawn_blocking({
            let private = self.accepted.root.private.path().to_path_buf();
            let attempt_id = attempt_id.to_owned();
            let attempt_number = self.accepted.attempt_number;
            let result = result.clone();
            let artifacts = artifacts.clone();
            let prior = self.accepted.continuation.as_ref().and_then(|offer| {
                self.accepted
                    .root
                    .retained_private_roots
                    .get(&offer.prior_attempt_id)
                    .map(|path| {
                        (
                            path.clone(),
                            offer.prior_attempt_id.clone(),
                            attempt_number.saturating_sub(1),
                        )
                    })
            });
            move || {
                useful_execution::retain_cloud_continuation_evidence(
                    &private,
                    &attempt_id,
                    attempt_number,
                    &result,
                    &artifacts,
                    prior
                        .as_ref()
                        .map(|(path, id, number)| (path.as_path(), id.as_str(), *number)),
                )
            }
        })
        .await;
        if !matches!(retain, Ok(Ok(()))) {
            self.collapse(
                "runner_internal_failure",
                "continuation_evidence_retention_failed",
                "continuation_execution",
            );
            return self
                .abort_unless_fenced(
                    &post_stop_fence,
                    assignment_id,
                    attempt_id,
                    last_sequence,
                    "runner_internal_failure",
                )
                .await;
        }
        // The settling owner snapshots after finalizers, before publication can
        // fail. Keep the snapshot with the retained report even without a set.
        let execution_root = self.accepted.root.execution.clone();
        self.accepted.root.settlement_snapshot = tokio::task::spawn_blocking(move || {
            useful_execution::capture_cloud_settlement_snapshot(&execution_root)
        })
        .await
        .ok()
        .and_then(Result::ok);
        let finished_at = RunnerExecutionClock.now();
        let prepared = match (
            self.runner_result(
                &admitted,
                &diagnostics,
                result.clone(),
                &observer,
                started_at,
                finished_at,
            ),
            self.accepted.primary_source(),
        ) {
            (Ok(run), Some(source)) => match prepare_cloud_workflow_result(
                &run,
                self.accepted.project_id().to_owned(),
                source.repository_connection_id.clone(),
                source.object_format.clone(),
                source.commit_oid.clone(),
                self.accepted.source_display_snapshot().map(|snapshot| {
                    CloudSourceDisplaySnapshotV1 {
                        organization_display_name: snapshot.organization_display_name.clone(),
                        project_name: snapshot.project_name.clone(),
                        repository: CloudSourceDisplayRepositoryV1 {
                            provider_kind: snapshot.repository.provider_kind.clone(),
                            instance_url: snapshot.repository.instance_url.clone(),
                            full_name: snapshot.repository.full_name.clone(),
                        },
                    }
                }),
            ) {
                Ok(prepared) => Some(prepared),
                Err(error) => {
                    let (phase, kind, invariant) = error.diagnostic_codes();
                    let private_root = self.accepted.root.private.path().to_path_buf();
                    let retained = tokio::task::spawn_blocking(move || {
                        retain_result_publication_failure(
                            &private_root,
                            &run.outcome,
                            &run.steps,
                            run.finalization.as_ref(),
                            (phase, kind, invariant),
                        )
                    })
                    .await;
                    if !matches!(retained, Ok(Ok(()))) {
                        self.record_preparation_failure(
                            "diagnostic_retention",
                            "diagnostic_retention_failed",
                            Vec::new(),
                        );
                    }
                    let mut details = vec![
                        KeyValue::new(telemetry::attribute::ARTIFACT_PUBLICATION_PHASE, phase),
                        KeyValue::new(telemetry::attribute::ARTIFACT_PUBLICATION_KIND, kind),
                    ];
                    if let Some(invariant) = invariant {
                        details.push(KeyValue::new(
                            telemetry::attribute::ARTIFACT_RESULT_INVARIANT,
                            invariant,
                        ));
                    }
                    self.record_preparation_failure(
                        "result_publication",
                        "publication_failed",
                        details,
                    );
                    None
                }
            },
            (Ok(_), None) => {
                self.record_preparation_failure("runner_result", "missing_source", Vec::new());
                None
            }
            (Err(failure), _) => {
                self.collapse("runner_internal_failure", failure.code, "bundle_generation");
                let mut details = Vec::new();
                if let Some(node) = failure.node {
                    details.push(KeyValue::new(telemetry::attribute::ARTIFACT_NODE_ID, node));
                }
                self.record_preparation_failure("runner_result", failure.code, details);
                None
            }
        };
        let carriers_ready = match &prepared {
            Some(prepared) => match verify_prepared_carriers(&artifacts, prepared).await {
                Ok(()) => true,
                Err(failure) => {
                    self.record_preparation_failure(
                        "carrier_verification",
                        failure.code,
                        failure
                            .member_index
                            .map(|index| {
                                KeyValue::new(
                                    telemetry::attribute::ARTIFACT_MEMBER_INDEX,
                                    telemetry::integer(index),
                                )
                            })
                            .into_iter()
                            .collect(),
                    );
                    false
                }
            },
            None => false,
        };
        let delivery = match (prepared, carriers_ready) {
            (Some(prepared), true) => {
                self.run_event.enter(RunPhase::Upload);
                let delivery = self
                    .deliver_artifacts(assignment_id, attempt_id, &artifacts, prepared)
                    .await;
                self.run_event.leave(match &delivery {
                    Ok(
                        ArtifactDeliveryOutcome::Delivered { .. }
                        | ArtifactDeliveryOutcome::Prepared { .. },
                    ) => PhaseEnd::Succeeded,
                    Ok(
                        ArtifactDeliveryOutcome::Failed(_) | ArtifactDeliveryOutcome::AuthorityLost,
                    )
                    | Err(_) => PhaseEnd::Failed,
                });
                delivery
            }
            _ => Ok(internal_delivery_failure("preparation")),
        };
        let delivery = match delivery {
            Ok(delivery) => delivery,
            Err(error) => {
                self.lease_loss.name(LeaseLossReason::ClockFailed);
                self.lease_clock_failure(error);
                post_stop_fence.fence();
                self.accepted.process_guards.begin_forced_containment();
                return ExecutionCompletion::lease_clock_failed(self.abort(
                    assignment_id,
                    attempt_id,
                    last_sequence,
                    "runner_internal_failure",
                ));
            }
        };
        if delivery == ArtifactDeliveryOutcome::AuthorityLost {
            return ExecutionCompletion::fenced(None);
        }
        let infrastructure_interruption = infrastructure_interruption.or(match &result.outcome {
            RunOutcome::Cancelled {
                reason: CancellationReason::RunnerShutdown,
            } => Some(InfrastructureInterruption::RunnerShutdown),
            RunOutcome::Cancelled {
                reason: CancellationReason::ExecutionLeaseExpired,
            } => Some(InfrastructureInterruption::ExecutionLeaseExpired),
            RunOutcome::Succeeded
            | RunOutcome::Failed { .. }
            | RunOutcome::Cancelled { .. }
            | RunOutcome::Waiting { .. }
            | RunOutcome::Continued { .. } => None,
        });
        let workspace_disposition = match (&result.outcome, &delivery) {
            (RunOutcome::Succeeded, ArtifactDeliveryOutcome::Prepared { .. }) => {
                WorkspaceDisposition::Remove
            }
            (RunOutcome::Succeeded, _) => {
                WorkspaceDisposition::Retain(RetentionReason::ArtifactDeliveryFailed)
            }
            (
                RunOutcome::Failed { .. }
                | RunOutcome::Waiting { .. }
                | RunOutcome::Continued { .. },
                _,
            ) => WorkspaceDisposition::Retain(RetentionReason::Failed),
            (RunOutcome::Cancelled { .. }, _) if infrastructure_interruption.is_some() => {
                WorkspaceDisposition::Retain(RetentionReason::Interrupted)
            }
            (
                RunOutcome::Cancelled {
                    reason:
                        CancellationReason::RunnerShutdown
                        | CancellationReason::UserRequest
                        | CancellationReason::ForceAbort,
                },
                _,
            ) => WorkspaceDisposition::Retain(RetentionReason::Cancelled),
            (RunOutcome::Cancelled { .. }, _) => {
                WorkspaceDisposition::Retain(RetentionReason::Failed)
            }
        };
        let artifact_delivery = artifact_delivery_result(&delivery);

        let finalization = result
            .finalization_summary
            .as_ref()
            .map(finalization_summary);
        let recovery_summaries = terminal_recovery_summaries(&result.recoveries);
        let report = match result.outcome {
            RunOutcome::Succeeded => ExecutionReport::Finished {
                final_execution_event_sequence: last_sequence,
                outcome: terminal_outcome(
                    "succeeded",
                    None,
                    None,
                    finalization,
                    result.force_abort,
                    recovery_summaries.clone(),
                ),
                artifact_delivery,
                diagnostic: None,
            },
            RunOutcome::Failed { primary_issue, .. } => ExecutionReport::Finished {
                diagnostic: primary_issue.runner_diagnostic().or_else(|| {
                    let issue = workflow_issue(&primary_issue);
                    issue
                        .get("node")
                        .and_then(|node| node.get("id"))
                        .and_then(serde_json::Value::as_str)
                        .zip(issue.get("detail"))
                        .and_then(|(step, detail)| {
                            git_capture_diagnostic(step, detail, &diagnostics)
                        })
                }),
                final_execution_event_sequence: last_sequence,
                outcome: terminal_outcome(
                    "failed",
                    Some(workflow_issue(&primary_issue)),
                    None,
                    finalization,
                    result.force_abort,
                    recovery_summaries,
                ),
                artifact_delivery,
            },
            RunOutcome::Cancelled { reason } => {
                let report = if let Some(interruption) = infrastructure_interruption {
                    let Some(report) = self.interruption_report(
                        last_sequence,
                        interruption,
                        terminal_outcome(
                            "cancelled",
                            None,
                            Some(reason.as_str()),
                            finalization,
                            result.force_abort,
                            recovery_summaries,
                        ),
                        artifact_delivery,
                    ) else {
                        return self.abort_retained(
                            assignment_id,
                            attempt_id,
                            last_sequence,
                            "runner_internal_failure",
                        );
                    };
                    report
                } else if matches!(
                    reason,
                    CancellationReason::UserRequest | CancellationReason::ForceAbort
                ) {
                    ExecutionReport::Finished {
                        diagnostic: None,
                        final_execution_event_sequence: last_sequence,
                        outcome: terminal_outcome(
                            "cancelled",
                            None,
                            Some(reason.as_str()),
                            finalization,
                            result.force_abort,
                            recovery_summaries,
                        ),
                        artifact_delivery,
                    }
                } else {
                    self.collapse(
                        "runner_internal_failure",
                        "unexpected_cancellation_reason",
                        "harness_execution",
                    );
                    return self
                        .abort_unless_fenced(
                            &post_stop_fence,
                            assignment_id,
                            attempt_id,
                            last_sequence,
                            "runner_internal_failure",
                        )
                        .await;
                };
                if matches!(
                    reason,
                    CancellationReason::UserRequest | CancellationReason::ForceAbort
                ) {
                    return ExecutionCompletion::containment_gated(report, workspace_disposition);
                }
                report
            }
            // Cloud admission refuses `workflow` steps, so no runner attempt waits or
            // continues; one that did is an internal failure.
            RunOutcome::Waiting { .. } | RunOutcome::Continued { .. } => {
                self.collapse(
                    "runner_internal_failure",
                    "unexpected_waiting_outcome",
                    "harness_execution",
                );
                return self
                    .abort_unless_fenced(
                        &post_stop_fence,
                        assignment_id,
                        attempt_id,
                        last_sequence,
                        "runner_internal_failure",
                    )
                    .await;
            }
        };
        ExecutionCompletion::containment_gated(report, workspace_disposition)
    }

    /// A tree run: `useful workflow run create`, or the adopted run of a continuation, and the
    /// resume loop under the assignment's lease, its root progress and step observations
    /// queued as they change, then the record's exit as the attempt's one terminal report,
    /// after the gate transitions that reach it and with no step transition.
    pub(super) async fn run_tree(
        &mut self,
        tree: &TreeRun,
        assignment_id: &str,
        attempt_id: &str,
    ) -> ExecutionCompletion {
        let post_stop_fence = PostStopFence::with_workflow_git(self.accepted.workflow_git.clone());
        let cancellation = tree.cancellation().source().clone();
        if let Err(completion) = self
            .ensure_execution_authority(&post_stop_fence, assignment_id, attempt_id)
            .await
        {
            return completion;
        }
        if self
            .enqueue(assignment_id, attempt_id, ExecutionReport::Started)
            .is_none()
        {
            return self.abort_retained(assignment_id, attempt_id, 0, "runner_internal_failure");
        }
        if let Err(completion) = self
            .wait_for_start_authority(&cancellation, &post_stop_fence, assignment_id, attempt_id)
            .await
        {
            return completion;
        }
        // A tree run on a GitHub project serves the workspace's Git read access under the
        // lease as an engine run does; one on a GitLab project has no relay to start.
        if self.accepted.workflow_git.is_some() {
            if !self.activate_workflow_git().await
                && cancellation.cancellation_reason() != Some(CancellationReason::RunnerShutdown)
            {
                return self.execution_environment_lost(
                    assignment_id,
                    attempt_id,
                    "workflow_git_activation_failed",
                    "workflow_git_activation",
                );
            }
            if let Err(completion) = self
                .ensure_execution_authority(&post_stop_fence, assignment_id, attempt_id)
                .await
            {
                return completion;
            }
        }
        let initial_authority = self.authority_updates.borrow().clone();
        let initial_wait = match self
            .lease_clock
            .start_wait(initial_authority.renewal_request)
        {
            Ok(wait) => wait,
            Err(error) => {
                self.lease_clock_failure(error);
                return self
                    .fail_before_execution(&post_stop_fence, assignment_id, attempt_id)
                    .await;
            }
        };
        self.run_event.enter(RunPhase::Execution);
        let report = |report| self.enqueue(assignment_id, attempt_id, report).is_some();
        let execution = mark_engine_terminal(
            run_under_lease(
                tree.drive(&report),
                &self.lease_loss,
                &self.lease_clock,
                self.authority_updates.clone(),
                self.infrastructure_interruption.clone(),
                Some((initial_authority.sequence, initial_wait)),
                &self.causal_lease,
                &self.outbox,
                assignment_id,
                attempt_id,
                &post_stop_fence,
                &self.accepted.process_guards,
            ),
            Arc::clone(&self.engine_terminal),
        )
        .await;
        if let Some(workflow_git) = &self.accepted.workflow_git {
            workflow_git.disable();
        }
        let delivery = tree.record_delivery();
        if let Some(end) = delivery.end {
            self.run_event
                .set(KeyValue::new(telemetry::attribute::RECORD_DELIVERY, end));
        }
        if let Some(failure) = delivery.failure {
            self.run_event
                .set(KeyValue::new(telemetry::attribute::RECORD_FAILURE, failure));
        }
        if let Some(sequence) = delivery.sequence.and_then(|s| i64::try_from(s).ok()) {
            self.run_event.set(KeyValue::new(
                telemetry::attribute::RECORD_SEQUENCE,
                sequence,
            ));
        }
        let end = match execution {
            LeaseExecution::Completed {
                output: Ok(end), ..
            } => end,
            LeaseExecution::Completed {
                output: Err(super::super::tree_run::DriveFailure::ReportUnqueued),
                ..
            } => {
                self.run_event.leave(PhaseEnd::Failed);
                return self.abort_retained(
                    assignment_id,
                    attempt_id,
                    0,
                    "runner_internal_failure",
                );
            }
            LeaseExecution::Completed {
                output: Err(super::super::tree_run::DriveFailure::Cause(cause)),
                ..
            } => {
                self.run_event.leave(PhaseEnd::Failed);
                self.collapse("runner_internal_failure", cause, "harness_execution");
                return self
                    .abort_unless_fenced(
                        &post_stop_fence,
                        assignment_id,
                        attempt_id,
                        0,
                        "runner_internal_failure",
                    )
                    .await;
            }
            LeaseExecution::ContainmentDeadline => {
                self.run_event.leave(PhaseEnd::TimedOut);
                return ExecutionCompletion::fenced(None);
            }
            LeaseExecution::LeaseClockFailed { quiescent, error } => {
                self.run_event.leave(PhaseEnd::Failed);
                self.lease_clock_failure(error);
                let report = quiescent
                    .then(|| self.abort(assignment_id, attempt_id, 0, "runner_internal_failure"));
                return ExecutionCompletion::lease_clock_failed(report.flatten());
            }
        };
        // A `mirror/` the runner could not read reports no writes and no
        // release; the run event keeps why.
        if let Some(failure) = end.mirror_failure {
            self.run_event.set(KeyValue::new(
                telemetry::attribute::MIRROR_READ_FAILURE,
                failure,
            ));
        }
        // An export the runner could not list is left out of the finish; the
        // run event keeps the class of the first.
        if let Some(failure) = end.export_failure {
            self.run_event.set(KeyValue::new(
                telemetry::attribute::EXPORT_READ_FAILURE,
                failure,
            ));
        }
        let (transitions, result, tree_exit) = match end.conclusion() {
            TreeConclusion::Terminal {
                transitions,
                result,
                exit,
            } => (transitions, result, exit),
            // No record, an exited record with no engine result or a failed one without
            // its issue, or a record a cancellation left unsettled has no truthful result:
            // the attempt is interrupted as the engine interrupts an unexpected outcome.
            TreeConclusion::Unreportable(cause) => {
                self.run_event.leave(PhaseEnd::Failed);
                self.collapse("runner_internal_failure", cause, "harness_execution");
                return self
                    .abort_unless_fenced(
                        &post_stop_fence,
                        assignment_id,
                        attempt_id,
                        0,
                        "runner_internal_failure",
                    )
                    .await;
            }
        };
        self.run_event.leave(match &result {
            TransportResult::Released | TransportResult::Succeeded => PhaseEnd::Succeeded,
            TransportResult::Failed { .. } => PhaseEnd::Failed,
            TransportResult::Interrupted {
                reason: CancellationReason::ExecutionLeaseExpired,
            } => self
                .lease_loss
                .reason()
                .map_or(PhaseEnd::TimedOut, PhaseEnd::LeaseLost),
            TransportResult::Cancelled { .. } | TransportResult::Interrupted { .. } => {
                PhaseEnd::Cancelled
            }
        });
        let last_sequence =
            match self.enqueue_gate_transitions(assignment_id, attempt_id, transitions) {
                Ok(sequence) => sequence,
                Err(completion) => return *completion,
            };
        // A tree run delivers no result set: the required field reads `failed` at
        // `preparation` for every finish, a succeeded one included, and means only that no set
        // was delivered. The runner keeps the run-scoped home on success.
        let artifact_delivery = artifact_delivery_result(&internal_delivery_failure("preparation"));
        let (report, disposition) = match result {
            TransportResult::Released => (
                ExecutionReport::Released {
                    final_execution_event_sequence: last_sequence,
                },
                WorkspaceDisposition::Retain(RetentionReason::Released),
            ),
            TransportResult::Interrupted { reason } => {
                let interruption = if reason == CancellationReason::RunnerShutdown {
                    InfrastructureInterruption::RunnerShutdown
                } else {
                    InfrastructureInterruption::ExecutionLeaseExpired
                };
                let Some(report) = self.interruption_report(
                    last_sequence,
                    interruption,
                    result.outcome(),
                    artifact_delivery,
                ) else {
                    return self.abort_retained(
                        assignment_id,
                        attempt_id,
                        last_sequence,
                        "runner_internal_failure",
                    );
                };
                (
                    report,
                    WorkspaceDisposition::Retain(RetentionReason::Interrupted),
                )
            }
            result => {
                // A failure the runner classified itself, such as a refused first resume of
                // an adopted run, carries its safe facts; it is an ordinary finish, so the
                // workspace stays retained and no boot fault is recorded.
                let outcome = result.outcome();
                let (diagnostic, disposition) = match result {
                    TransportResult::Succeeded => (
                        None,
                        WorkspaceDisposition::Retain(RetentionReason::Succeeded),
                    ),
                    TransportResult::Cancelled { .. } => (
                        None,
                        WorkspaceDisposition::Retain(RetentionReason::Cancelled),
                    ),
                    TransportResult::Failed { diagnostic, .. } => (
                        diagnostic,
                        WorkspaceDisposition::Retain(RetentionReason::Failed),
                    ),
                    TransportResult::Released | TransportResult::Interrupted { .. } => {
                        (None, WorkspaceDisposition::Retain(RetentionReason::Failed))
                    }
                };
                (
                    ExecutionReport::TreeFinished {
                        final_execution_event_sequence: last_sequence,
                        outcome,
                        artifact_delivery,
                        diagnostic,
                        exit: tree_exit,
                    },
                    disposition,
                )
            }
        };
        ExecutionCompletion::containment_gated(report, disposition)
    }

    pub(super) fn enqueue_gate_transitions(
        &self,
        assignment_id: &str,
        attempt_id: &str,
        transitions: Vec<Value>,
    ) -> Result<u64, Box<ExecutionCompletion>> {
        let mut last_sequence = 0;
        for workflow_event in transitions {
            let sequence = last_sequence + 1;
            let report = ExecutionReport::Transition {
                execution_event_sequence: sequence,
                workflow_event,
                diagnostic: None,
            };
            if self.enqueue(assignment_id, attempt_id, report).is_none() {
                return Err(Box::new(self.abort_retained(
                    assignment_id,
                    attempt_id,
                    last_sequence,
                    "runner_internal_failure",
                )));
            }
            last_sequence = sequence;
        }
        Ok(last_sequence)
    }

    pub(super) fn interruption_report(
        &self,
        final_execution_event_sequence: u64,
        interruption: InfrastructureInterruption,
        terminal_outcome: Value,
        artifact_delivery: Value,
    ) -> Option<ExecutionReport> {
        let lease_loss = match interruption {
            InfrastructureInterruption::RunnerShutdown => None,
            InfrastructureInterruption::ExecutionLeaseExpired => Some(self.lease_loss.reason()?),
        };
        Some(ExecutionReport::Interrupted {
            final_execution_event_sequence,
            reason: interruption.report_reason().to_owned(),
            lease_loss,
            terminal_outcome,
            artifact_delivery,
        })
    }
}
