use super::*;

#[derive(Debug, PartialEq)]
enum FinishedDisposition {
    ContainmentFailed,
    PreExecutionCancellation,
    Acknowledged,
    WithoutReport,
    AwaitAcknowledgement(u64, Option<TokioInstant>),
}

fn finished_disposition(
    quiescence: ProcessQuiescence,
    report: Option<u64>,
    acknowledged: bool,
    pending_pre_execution_cancellation: bool,
    deadline: Option<(TokioInstant, bool)>,
) -> FinishedDisposition {
    if quiescence == ProcessQuiescence::Failed {
        return FinishedDisposition::ContainmentFailed;
    }
    if acknowledged {
        return FinishedDisposition::Acknowledged;
    }
    let Some(id) = report else {
        return if pending_pre_execution_cancellation {
            FinishedDisposition::PreExecutionCancellation
        } else {
            FinishedDisposition::WithoutReport
        };
    };
    match deadline {
        Some((deadline, true)) => FinishedDisposition::AwaitAcknowledgement(id, Some(deadline)),
        Some((_, false)) => FinishedDisposition::WithoutReport,
        None => FinishedDisposition::AwaitAcknowledgement(id, None),
    }
}

impl AssignmentManager {
    pub(super) fn drain_events(&mut self) {
        self.artifact_delivery.drain_uploads();
        let mut handled_event = false;
        while let Ok(event) = self.events.try_recv() {
            handled_event = true;
            match event {
                ManagerEvent::WorkspacePrepared {
                    assignment_id,
                    root,
                } => {
                    let root = root.map(|root| *root);
                    let Some(mut preparing) =
                        self.take_held(&assignment_id, HeldAssignment::preparing)
                    else {
                        if let Ok(root) = root {
                            release_unclaimed_assignment_root(root);
                        }
                        continue;
                    };
                    preparing.root_preparation = None;
                    match root {
                        Ok(root) if preparing.cancellation.is_cancelled() => {
                            let identity = AssignmentIdentity::from_offer(&preparing.offer);
                            let disposition = self.welcome_preparation_disposition(&assignment_id);
                            if disposition != WorkspaceDisposition::Remove
                                && self.has_pending_pre_execution_cancellation(&assignment_id)
                            {
                                self.begin_assignment_finalization(
                                    assignment_id,
                                    root,
                                    ProcessQuiescence::Proven,
                                    WorkspaceDisposition::Retain(RetentionReason::Cancelled),
                                    ReleaseAfter::PreExecutionCancellation(Box::new(identity)),
                                );
                            } else {
                                self.finish_offered_run(
                                    &assignment_id,
                                    &preparing.run_event,
                                    "aborted",
                                );
                                self.begin_assignment_finalization(
                                    assignment_id,
                                    root,
                                    ProcessQuiescence::Proven,
                                    disposition,
                                    ReleaseAfter::Idle,
                                );
                            }
                        }
                        Ok(root) => {
                            let preparation = AssignmentObservation::Preparing {
                                effect_id: preparing.offer.effect_id.clone(),
                                assignment_id: assignment_id.clone(),
                                offered_execution_spec_id: preparing
                                    .offer
                                    .execution_spec
                                    .execution_spec_id
                                    .clone(),
                            };
                            if self.outbox.enqueue(preparation).is_err() {
                                self.finish_offered_run(
                                    &assignment_id,
                                    &preparing.run_event,
                                    "aborted",
                                );
                                self.begin_assignment_cleanup(
                                    assignment_id,
                                    root,
                                    ProcessQuiescence::Proven,
                                    ReleaseAfter::Idle,
                                );
                            } else {
                                preparing.root = Some(root);
                                self.hold(HeldAssignment::Preparing(preparing));
                            }
                        }
                        Err(error) => {
                            self.notify_run_ended();
                            let cleanup_failed =
                                error == AssignmentRootCreationError::CleanupFailed;
                            if cleanup_failed {
                                self.cleanup_failed = true;
                            }
                            if !preparing.cancellation.is_cancelled() {
                                let offer = preparing.offer;
                                let decline = match (&offer.continuation, error) {
                                    (Some(_), AssignmentRootCreationError::OwnershipUnproven) => {
                                        AssignmentDecline::RunnerUnable(
                                            RunnerUnableReason::OwnershipUnproven,
                                        )
                                    }
                                    (Some(_), AssignmentRootCreationError::Unavailable) => {
                                        AssignmentDecline::RunnerUnable(
                                            RunnerUnableReason::RetainedWorkspaceUnavailable,
                                        )
                                    }
                                    _ => environment_unavailable(),
                                };
                                self.reject_offered_run(
                                    &assignment_id,
                                    &preparing.run_event,
                                    &decline,
                                );
                                let response = rejected(&offer, decline);
                                let _ = self.retain_decision(offer, response);
                            } else if !cleanup_failed
                                && self.has_pending_pre_execution_cancellation(&assignment_id)
                            {
                                self.complete_pre_execution_cancellation(
                                    AssignmentIdentity::from_offer(&preparing.offer),
                                );
                            } else {
                                self.finish_offered_run(
                                    &assignment_id,
                                    &preparing.run_event,
                                    "aborted",
                                );
                            }
                            self.outbox.wake();
                        }
                    }
                }
                ManagerEvent::Prepared {
                    offer,
                    prepare_effect_id,
                    deadline,
                    admission,
                } => {
                    let Some(mut preparing) =
                        self.take_held(&offer.assignment_id, HeldAssignment::preparing)
                    else {
                        continue;
                    };
                    if !same_assignment(&preparing.offer, &offer) {
                        self.hold(HeldAssignment::Preparing(preparing));
                        continue;
                    }
                    if preparing.cancellation.is_cancelled() || deadline.remaining().is_none() {
                        if let Some(event) = preparing.preparation_event.take() {
                            event.finish(TelemetryOutcome::Cancelled);
                        }
                        // The deadline fence cancels the same capture as a
                        // gateway cancellation or a shutdown; only those two
                        // leave state of their own behind. A release has
                        // already ended the run, so its leave finds nothing.
                        if self.has_pending_pre_execution_cancellation(&offer.assignment_id)
                            || self.shutting_down
                        {
                            preparing.run_event.leave(PhaseEnd::Cancelled);
                        } else {
                            preparing.run_event.leave(PhaseEnd::TimedOut);
                        }
                        let root = match *admission {
                            Ok(accepted) => accepted.root,
                            Err(failure) => failure.0,
                        };
                        let identity = AssignmentIdentity::from_offer(&offer);
                        let disposition =
                            self.welcome_preparation_disposition(&offer.assignment_id);
                        if disposition != WorkspaceDisposition::Remove
                            && self.has_pending_pre_execution_cancellation(&offer.assignment_id)
                        {
                            self.begin_assignment_finalization(
                                offer.assignment_id.clone(),
                                root,
                                ProcessQuiescence::Proven,
                                WorkspaceDisposition::Retain(RetentionReason::Cancelled),
                                ReleaseAfter::PreExecutionCancellation(Box::new(identity)),
                            );
                        } else {
                            self.finish_offered_run(
                                &offer.assignment_id,
                                &preparing.run_event,
                                "aborted",
                            );
                            self.begin_assignment_finalization(
                                offer.assignment_id.clone(),
                                root,
                                ProcessQuiescence::Proven,
                                disposition,
                                ReleaseAfter::Idle,
                            );
                        }
                        continue;
                    }
                    let end = if admission.is_ok() {
                        PhaseEnd::Succeeded
                    } else {
                        PhaseEnd::Failed
                    };
                    if let Some(event) = preparing.preparation_event.take() {
                        event.finish(end.outcome());
                    }
                    preparing.run_event.leave(end);
                    match *admission {
                        Ok(accepted) => {
                            self.hold(HeldAssignment::Accepted(Box::new(accepted)));
                            if offer.continuation.is_some() {
                                self.runner_events.record(LoggedEvent::RunContinued {
                                    run_id: offer.run_id.clone(),
                                    assignment_id: offer.assignment_id.clone(),
                                });
                            }
                            let response = AssignmentDecision::Accepted {
                                effect_id: prepare_effect_id.clone(),
                                assignment_id: offer.assignment_id.clone(),
                                offered_execution_spec_id: offer
                                    .execution_spec
                                    .execution_spec_id
                                    .clone(),
                            };
                            if self.retain_decision(*offer, response).is_err()
                                && let Some(accepted) = self.take_held(
                                    &preparing.offer.assignment_id,
                                    HeldAssignment::accepted,
                                )
                            {
                                self.finish_offered_run(
                                    accepted.assignment_id(),
                                    &preparing.run_event,
                                    "aborted",
                                );
                                self.begin_assignment_cleanup(
                                    accepted.identity.assignment_id.clone(),
                                    accepted.root,
                                    ProcessQuiescence::Proven,
                                    ReleaseAfter::Idle,
                                );
                            }
                        }
                        Err(failure) => {
                            let (root, decline) = *failure;
                            self.reject_offered_run(
                                &offer.assignment_id,
                                &preparing.run_event,
                                &decline,
                            );
                            let response = AssignmentDecision::Rejected {
                                effect_id: prepare_effect_id,
                                assignment_id: offer.assignment_id.clone(),
                                decline,
                            };
                            let _ = self.retain_decision(*offer, response);
                            self.begin_assignment_cleanup(
                                preparing.offer.assignment_id,
                                root,
                                ProcessQuiescence::Proven,
                                ReleaseAfter::Idle,
                            );
                        }
                    }
                }
                ManagerEvent::WorkspaceReleased {
                    assignment_id,
                    result,
                } => {
                    if let Some(running) = self.running_mut(&assignment_id) {
                        running.workspace_release = Some(result);
                    }
                }
                ManagerEvent::Finished {
                    assignment_id,
                    final_observation_id,
                    fenced,
                    retained_root,
                    quiescence,
                    quiescence_failure,
                    workspace_disposition,
                } => {
                    // A delayed completion must not discard the assignment in another
                    // phase of its lifecycle, nor another assignment.
                    let Some(running) = self.take_held(&assignment_id, HeldAssignment::running)
                    else {
                        continue;
                    };
                    let stopped_disposition =
                        self.outbox.stopped_workspace_disposition(&assignment_id);
                    let stopped_by_cloud = stopped_disposition.is_some();
                    let final_observation_id = final_observation_id.filter(|_| !stopped_by_cloud);
                    // Cloud can acknowledge the report while the job releases its workspace.
                    let acknowledged =
                        final_observation_id.is_some_and(|id| !self.outbox.contains(id));
                    let workspace_disposition =
                        stopped_disposition.unwrap_or(workspace_disposition);
                    let fenced = fenced || stopped_by_cloud;
                    let reported_wait = running.reported_wait();
                    self.keep_settled_run(&running);
                    let identity = running.identity;
                    let retained_root = retained_root.map(|root| *root);
                    let deadline_status = self.shutdown_cleanup_deadline.map(|deadline| {
                        (
                            deadline,
                            TokioInstant::from_std(useful_support::monotonic_now()) < deadline,
                        )
                    });
                    let disposition = finished_disposition(
                        quiescence,
                        final_observation_id,
                        acknowledged,
                        stopped_disposition != Some(WorkspaceDisposition::Remove)
                            && self.has_pending_pre_execution_cancellation(&assignment_id),
                        deadline_status,
                    );
                    match disposition {
                        FinishedDisposition::ContainmentFailed => {
                            // Unproven process containment permanently fences this boot from
                            // admitting another assignment, even after its roots are retained.
                            self.cleanup_failed = true;
                            self.quiescence_failure = quiescence_failure;
                            let pending_report = final_observation_id.filter(|_| {
                                !acknowledged
                                    && !deadline_status.is_some_and(|(_, pending)| !pending)
                            });
                            let after = if let Some(id) = pending_report {
                                // Keep the fenced boot alive until Cloud has the report.
                                self.cleanup_failure_reports
                                    .insert(id, assignment_id.clone());
                                if let Some((deadline, _)) = deadline_status {
                                    self.start_final_grace(
                                        assignment_id.clone(),
                                        id,
                                        deadline,
                                        false,
                                    );
                                }
                                ReleaseAfter::Reporting(Box::new(ReportingAssignment {
                                    identity,
                                    reported_wait,
                                }))
                            } else {
                                if !acknowledged {
                                    self.finish_run_event(
                                        &assignment_id,
                                        Some(if fenced { "fenced" } else { "aborted" }),
                                    );
                                    self.retire_assignment_observations(&assignment_id);
                                }
                                ReleaseAfter::Idle
                            };
                            self.cleanup_retained_root(
                                assignment_id,
                                retained_root,
                                ProcessQuiescence::Failed,
                                workspace_disposition,
                                after,
                            );
                        }
                        FinishedDisposition::PreExecutionCancellation => {
                            self.cleanup_retained_root(
                                assignment_id,
                                retained_root,
                                quiescence,
                                workspace_disposition,
                                ReleaseAfter::PreExecutionCancellation(Box::new(identity)),
                            );
                        }
                        FinishedDisposition::Acknowledged => {
                            self.cleanup_retained_root(
                                assignment_id,
                                retained_root,
                                quiescence,
                                workspace_disposition,
                                ReleaseAfter::Idle,
                            );
                        }
                        FinishedDisposition::WithoutReport => {
                            self.finish_without_reporting(
                                assignment_id,
                                retained_root,
                                quiescence,
                                workspace_disposition,
                                fenced,
                            );
                        }
                        FinishedDisposition::AwaitAcknowledgement(id, deadline) => {
                            self.hold(HeldAssignment::Finishing(Box::new(FinishingAssignment {
                                identity: identity.clone(),
                                final_observation_id: id,
                                root: retained_root,
                                workspace_disposition,
                                reported_wait,
                            })));
                            if let Some(deadline) = deadline {
                                self.start_final_grace(identity.assignment_id, id, deadline, false);
                            }
                        }
                    }
                }
                ManagerEvent::FinalGraceElapsed {
                    assignment_id,
                    final_observation_id,
                    continue_reporting,
                } => {
                    if self
                        .cleanup_failure_reports
                        .remove(&final_observation_id)
                        .is_some()
                    {
                        self.stop_welcome_assignment(&assignment_id);
                        continue;
                    }
                    if self.fenced_final_graces.remove(&FencedFinalGrace {
                        assignment_id: assignment_id.clone(),
                        final_observation_id,
                    }) {
                        // The terminal report was fenced on successor admission;
                        // this timer cannot resume predecessor reporting.
                        continue;
                    }
                    // Acknowledgement can release the assignment before its grace timer
                    // fires. Preserve whatever is held.
                    let Some(finishing) = self.take_held(&assignment_id, HeldAssignment::finishing)
                    else {
                        continue;
                    };
                    if finishing.final_observation_id == final_observation_id {
                        let workspace_disposition = finishing.workspace_disposition;
                        let after = if continue_reporting {
                            ReleaseAfter::Reporting(Box::new(ReportingAssignment {
                                identity: finishing.identity,
                                reported_wait: finishing.reported_wait,
                            }))
                        } else {
                            self.finish_run_event(&assignment_id, Some("aborted"));
                            self.retire_assignment_observations(&assignment_id);
                            ReleaseAfter::Idle
                        };
                        self.cleanup_retained_root(
                            assignment_id,
                            finishing.root,
                            ProcessQuiescence::Proven,
                            workspace_disposition,
                            after,
                        );
                    } else {
                        self.hold(HeldAssignment::Finishing(finishing));
                    }
                }
                ManagerEvent::CleanupFinished {
                    assignment_id,
                    result,
                } => self.finish_cleanup(assignment_id, result),
            }
        }
        if handled_event {
            self.outbox
                .forget_stopped_assignments(|id| self.held.contains_key(id));
        }
        self.interrupt_held_after_cleanup_failure();
        self.finish_authority_shutdown();
        self.forget_ended_offer_facts();
    }

    pub(super) fn has_pending_pre_execution_cancellation(&self, assignment_id: &str) -> bool {
        !self.outbox.assignment_is_stopped(assignment_id)
            && self.cancellations.iter().any(|retained| {
                retained.command.assignment_id == assignment_id
                    && retained.application.is_some()
                    && !retained.ready
            })
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "arm the local final acknowledgement deadline"
    )]
    pub(super) fn start_final_grace(
        &self,
        assignment_id: String,
        final_observation_id: u64,
        deadline: TokioInstant,
        continue_reporting: bool,
    ) {
        let sender = self.event_sender.clone();
        let outbox = self.outbox.clone();
        tokio::spawn(async move {
            tokio::time::sleep_until(deadline).await;
            let _ = sender.send(ManagerEvent::FinalGraceElapsed {
                assignment_id,
                final_observation_id,
                continue_reporting,
            });
            outbox.wake();
        });
    }

    pub(super) fn apply_successor_fences(&mut self, successor_assignment_id: &str) {
        // Only a predecessor that never reported a wait is settled by the successor's
        // offer.
        let predecessors: Vec<String> = self
            .reporting
            .iter()
            .filter(|(assignment_id, reporting)| {
                *assignment_id != successor_assignment_id && !reporting.reported_wait
            })
            .map(|(assignment_id, _)| assignment_id.clone())
            .collect();
        for predecessor in predecessors {
            self.retire_assignment_observations(&predecessor);
            self.reporting.remove(&predecessor);
            self.notify_run_ended();
        }
        let rejected_assignments: Vec<_> = self
            .decisions
            .iter()
            .filter(|decision| {
                decision.offer.assignment_id != successor_assignment_id
                    && matches!(decision.response, AssignmentDecision::Rejected { .. })
            })
            .map(|decision| decision.offer.assignment_id.clone())
            .collect();
        for assignment_id in rejected_assignments {
            self.retire_assignment_observations(&assignment_id);
        }
    }

    // Ends the assignment's `runner.run` record once and lists the assignment as
    // recent; a later call finds nothing and writes nothing.
    pub(super) fn finish_run_event(&mut self, assignment_id: &str, result: Option<&'static str>) {
        if let Some(event) = self.run_events.remove(assignment_id) {
            let end = event.finish(result);
            self.keep_recent_assignment(assignment_id, end);
        }
    }

    // Ends `run`, the run opened for an offer the runner is giving up, and
    // forgets it and lists the assignment as recent only while it is still the
    // assignment's recorded run: a declined duplicate offer must not end a live
    // run of the same assignment.
    pub(super) fn finish_offered_run(
        &mut self,
        assignment_id: &str,
        run: &RunEvent,
        result: &'static str,
    ) {
        let recorded = self
            .run_events
            .get(assignment_id)
            .is_some_and(|recorded| recorded.is(run));
        if recorded {
            self.run_events.remove(assignment_id);
        }
        let end = run.finish(Some(result));
        if recorded {
            self.keep_recent_assignment(assignment_id, end);
        }
    }

    /// Ends the run opened for an offer the runner answers with `decline`: names the
    /// decline on its record, then finishes it `rejected`. Every rejected ending
    /// goes through here.
    pub(super) fn reject_offered_run(
        &mut self,
        assignment_id: &str,
        run: &RunEvent,
        decline: &AssignmentDecline,
    ) {
        run.decline(decline);
        self.finish_offered_run(assignment_id, run, "rejected");
    }

    pub(super) fn retire_assignment_observations(&mut self, assignment_id: &str) {
        self.finish_run_event(assignment_id, Some("fenced"));
        let fenced = self.outbox.fence_assignment(assignment_id);
        for id in fenced {
            self.cleanup_failure_reports.remove(&id);
        }
        self.artifact_delivery.cancel_assignment(assignment_id);
        for decision in &mut self.decisions {
            if decision.offer.assignment_id == assignment_id
                && decision
                    .response_observation_id
                    .is_some_and(|id| !self.outbox.contains(id))
            {
                decision.response_observation_id = None;
            }
        }
        for cancellation in &mut self.cancellations {
            if cancellation.command.assignment_id == assignment_id
                && cancellation
                    .observation_id
                    .is_some_and(|id| !self.outbox.contains(id))
            {
                cancellation.observation_id = None;
            }
        }
    }

    pub(super) fn make_decision_room(&mut self) -> Result<(), AssignmentManagerFailure> {
        if self.decisions.len() < MAXIMUM_RETAINED_DECISIONS {
            return Ok(());
        }
        // Never the decision of an assignment that is accepted, running or finishing.
        let Some(index) = self.decisions.iter().position(|decision| {
            decision.response_observation_id.is_none()
                && !matches!(
                    self.held.get(&decision.offer.assignment_id),
                    Some(
                        HeldAssignment::Accepted(_)
                            | HeldAssignment::Running(_)
                            | HeldAssignment::Finishing(_)
                    )
                )
        }) else {
            return Err(AssignmentManagerFailure::DecisionCapacity);
        };
        self.decisions.remove(index);
        Ok(())
    }

    pub(super) fn retain_decision(
        &mut self,
        offer: AssignmentOffer,
        response: AssignmentDecision,
    ) -> Result<(), AssignmentManagerFailure> {
        let response_observation_id = self
            .outbox
            .enqueue(AssignmentObservation::Decision(response.clone()))
            .map_err(|_| AssignmentManagerFailure::DecisionCapacity)?;
        self.decisions.push_back(RetainedDecision {
            offer,
            response,
            response_observation_id: Some(response_observation_id),
            start: None,
            start_authorization: None,
        });
        Ok(())
    }

    pub(super) fn validate_admission_prerequisites(
        &self,
        offer: &AssignmentOffer,
    ) -> Result<(), AssignmentDecline> {
        if offer.continuation.is_some() {
            validate_effective_spec(&offer.execution_spec, true)?;
        } else {
            validate_execution_spec(&offer.execution_spec)?;
        }
        if let Some(continuation) = &offer.continuation
            && (continuation.definition_source.as_ref()
                != offer
                    .execution_spec
                    .source
                    .as_ref()
                    .map(|source| &source.workflow_definition_source)
                || continuation.effective_capacity != offer.execution_spec.capacity)
        {
            return Err(AssignmentDecline::ExecutionSpecInvalid(
                ExecutionSpecInvalidReason::WorkflowSourceDigestMismatch,
            ));
        }
        // The continuation root preparer authenticates the pinned retained
        // workspace before preparation; an ordinary offer must never substitute
        // its fresh execution tree for this requested baseline.
        Ok(())
    }

    pub(super) fn admission_runtime(&self, assignment_id: &str) -> AdmissionRuntime {
        let (preparation_event, run_event) = match self.preparing(assignment_id) {
            Some(preparing) => (
                preparing.preparation_event.clone(),
                preparing.run_event.clone(),
            ),
            None => (None, RunEvent::default()),
        };
        AdmissionRuntime {
            pi_installation: self.pi_installation.clone(),
            claude_code_installation: self.claude_code_installation.clone(),
            codex_installation: self.codex_installation.clone(),
            environment: self.environment.clone(),
            command_environment: crate::agent_login::CommandEnvironment::process(
                self.environment.clone(),
            ),
            step_view_roots: self.tree_run.step_view_roots().to_vec(),
            execution_version: Arc::clone(&self.execution_version),
            outbox: self.outbox.clone(),
            guard_processes: self.guard_processes,
            recorder: self.recorder.clone(),
            preparation_event,
            run_event,
            work_root: Arc::clone(&self.work_root),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finished_paths_are_selected_without_mutating_manager_state() {
        let deadline = TokioInstant::from_std(useful_support::monotonic_now());
        let proven = ProcessQuiescence::Proven;
        assert_eq!(
            finished_disposition(proven, Some(1), false, false, None),
            FinishedDisposition::AwaitAcknowledgement(1, None)
        );
        assert_eq!(
            finished_disposition(proven, Some(1), false, false, Some((deadline, true))),
            FinishedDisposition::AwaitAcknowledgement(1, Some(deadline))
        );
        assert_eq!(
            finished_disposition(proven, Some(1), false, false, Some((deadline, false))),
            FinishedDisposition::WithoutReport
        );
        assert_eq!(
            finished_disposition(proven, None, false, true, None),
            FinishedDisposition::PreExecutionCancellation
        );
        assert_eq!(
            finished_disposition(
                ProcessQuiescence::Failed,
                Some(1),
                false,
                false,
                Some((deadline, true))
            ),
            FinishedDisposition::ContainmentFailed
        );
    }
}
