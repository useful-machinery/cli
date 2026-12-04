use super::*;

const AUTHORITY_STOP_WITHIN: Duration = Duration::from_secs(45);

#[derive(Clone, Debug, Eq, PartialEq)]
pub(in crate::service) struct AssignmentPrepare {
    pub(in crate::service) effect_id: String,
    pub(in crate::service) assignment_id: String,
    pub(in crate::service) run_id: String,
    pub(in crate::service) attempt_id: String,
    pub(in crate::service) execution_spec_id: String,
    pub(in crate::service) preparation_expires_at: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(in crate::service) struct AssignmentStart {
    pub(in crate::service) effect_id: String,
    pub(in crate::service) assignment_id: String,
    pub(in crate::service) run_id: String,
    pub(in crate::service) attempt_id: String,
    pub(in crate::service) execution_spec_id: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(in crate::service) struct AssignmentCancel {
    pub(in crate::service) effect_id: String,
    pub(in crate::service) assignment_id: String,
    pub(in crate::service) run_id: String,
    pub(in crate::service) attempt_id: String,
    pub(in crate::service) request_id: String,
    pub(in crate::service) mode: CancellationMode,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(in crate::service) struct AssignmentRelease {
    pub(in crate::service) effect_id: String,
    pub(in crate::service) assignment_id: String,
    pub(in crate::service) run_id: String,
    pub(in crate::service) attempt_id: String,
    pub(in crate::service) reason: String,
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub(in crate::service) struct AssignmentCancellationApplication {
    pub(in crate::service) effect_id: String,
    pub(in crate::service) request_id: String,
    pub(in crate::service) assignment_id: String,
    pub(in crate::service) attempt_id: String,
    pub(in crate::service) mode: CancellationMode,
    pub(in crate::service) effective_mode: CancellationMode,
    pub(in crate::service) disposition: CancellationApplicationDisposition,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct RetainedCancellation {
    pub(super) command: AssignmentCancel,
    pub(super) application: Option<AssignmentCancellationApplication>,
    pub(super) observation_id: Option<u64>,
    pub(super) ready: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(in crate::service) struct AssignmentStartAuthorization {
    pub(in crate::service) effect_id: String,
    pub(in crate::service) assignment_id: String,
    pub(in crate::service) run_id: String,
    pub(in crate::service) attempt_id: String,
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub(in crate::service) enum AssignmentDecision {
    Accepted {
        effect_id: String,
        assignment_id: String,
        offered_execution_spec_id: String,
    },
    Rejected {
        effect_id: String,
        assignment_id: String,
        decline: AssignmentDecline,
    },
}

impl AssignmentDecision {
    pub(in crate::service) fn assignment_id(&self) -> &str {
        match self {
            Self::Accepted { assignment_id, .. } | Self::Rejected { assignment_id, .. } => {
                assignment_id
            }
        }
    }

    pub(in crate::service) fn runner_frame(&self, envelope: RunnerEnvelope) -> RunnerFrame {
        match self {
            Self::Accepted {
                effect_id,
                assignment_id,
                offered_execution_spec_id,
            } => RunnerFrame::AssignmentAccepted {
                envelope,
                effect_id: effect_id.clone(),
                assignment_id: assignment_id.clone(),
                offered_execution_spec_id: offered_execution_spec_id.clone(),
            },
            Self::Rejected {
                effect_id,
                assignment_id,
                decline,
            } => RunnerFrame::AssignmentRejected {
                envelope,
                effect_id: effect_id.clone(),
                assignment_id: assignment_id.clone(),
                decline: decline.clone(),
            },
        }
    }
}

impl AssignmentManager {
    pub(super) fn effective_cancellation_mode(
        &self,
        cancel: &AssignmentCancel,
    ) -> CancellationMode {
        if cancel.mode == CancellationMode::Force
            || self.cancellations.iter().any(|retained| {
                retained.command.assignment_id == cancel.assignment_id
                    && retained.application.as_ref().is_some_and(|application| {
                        application.effective_mode == CancellationMode::Force
                    })
            })
        {
            CancellationMode::Force
        } else {
            CancellationMode::Graceful
        }
    }

    pub(super) fn make_cancellation_room(&mut self) -> Result<(), AssignmentManagerFailure> {
        if self.cancellations.len() < MAXIMUM_RETAINED_DECISIONS {
            return Ok(());
        }
        // Never the entry of an assignment the runner holds or that still reports.
        let Some(index) = self.cancellations.iter().position(|retained| {
            retained.observation_id.is_none()
                && retained.ready
                && !self.held.contains_key(&retained.command.assignment_id)
                && !self.reporting.contains_key(&retained.command.assignment_id)
        }) else {
            return Err(AssignmentManagerFailure::DecisionCapacity);
        };
        self.cancellations.remove(index);
        Ok(())
    }

    pub(super) fn retain_cancellation(
        &mut self,
        command: AssignmentCancel,
        application: Option<AssignmentCancellationApplication>,
        ready: bool,
    ) -> Result<usize, AssignmentManagerFailure> {
        self.make_cancellation_room()?;
        self.cancellations.push_back(RetainedCancellation {
            command,
            application,
            observation_id: None,
            ready,
        });
        Ok(self.cancellations.len() - 1)
    }

    pub(super) fn emit_cancellation_application(
        &mut self,
        index: usize,
    ) -> Result<(), AssignmentManagerFailure> {
        let application = self.cancellations[index]
            .application
            .clone()
            .ok_or(AssignmentManagerFailure::ConflictingOffer)?;
        let observation_id = self
            .outbox
            .enqueue(AssignmentObservation::CancellationApplied(application))
            .map_err(|_| AssignmentManagerFailure::DecisionCapacity)?;
        self.cancellations[index].observation_id = Some(observation_id);
        self.cancellations[index].ready = true;
        Ok(())
    }

    pub(in crate::service) fn handle_start(
        &mut self,
        start: AssignmentStart,
    ) -> Result<Option<ExecutionJob>, AssignmentManagerFailure> {
        self.drain_events();
        if self.cancellation_uses_effect_id(&start.effect_id) {
            return Err(AssignmentManagerFailure::ConflictingOffer);
        }
        if self.decisions.iter().any(|decision| {
            decision
                .start
                .as_ref()
                .is_some_and(|known| known.effect_id == start.effect_id && known != &start)
        }) {
            return Err(AssignmentManagerFailure::ConflictingOffer);
        }
        let Some(index) = self
            .decisions
            .iter()
            .position(|decision| decision.offer.assignment_id == start.assignment_id)
        else {
            return Ok(None);
        };
        if !start_matches_offer(&start, &self.decisions[index].offer) {
            return Err(AssignmentManagerFailure::ConflictingOffer);
        }
        if let Some(known) = &self.decisions[index].start {
            return if known == &start {
                Ok(None)
            } else {
                Err(AssignmentManagerFailure::ConflictingOffer)
            };
        }
        self.decisions[index].start = Some(start.clone());

        let Some(mut accepted) = self.take_held(&start.assignment_id, HeldAssignment::accepted)
        else {
            return Ok(None);
        };
        let assignment_stop = match &accepted.execution {
            AcceptedExecution::Engine(_) => CaptureCancellation::default(),
            AcceptedExecution::Tree(tree) => tree.assignment_stop().clone(),
        };
        let tree_shutdown = match &accepted.execution {
            AcceptedExecution::Engine(_) => None,
            AcceptedExecution::Tree(tree) => Some(tree.shutdown().clone()),
        };
        let record_shutdown_deadline = match &accepted.execution {
            AcceptedExecution::Tree(tree) => tree.record_shutdown_deadline(),
            AcceptedExecution::Engine(_) => None,
        };
        let cancellation = accepted.execution.cancellation().source().clone();
        let (start_authority, start_authority_receiver) = tokio::sync::watch::channel(false);
        let (infrastructure_interruption, infrastructure_interruption_receiver) =
            tokio::sync::watch::channel(None);
        let workflow_git = accepted.workflow_git.clone();
        let cloud_waits = CloudWaits::default();
        if let Some(workflow_git) = &workflow_git {
            workflow_git.observe_cloud_waits(cloud_waits.clone());
        }
        if let Some(grant_tokens) = &accepted.grant_tokens {
            grant_tokens.observe_cloud_waits(cloud_waits.clone());
        }
        let engine_terminal = Arc::new(AtomicBool::new(false));
        // Open since the offer; a handle that was never offered starts empty
        // and opens at start authorization.
        let run_event = self
            .run_events
            .entry(accepted.assignment_id().to_owned())
            .or_default()
            .clone();
        // The run's view, which the manager's reads and the run's observer
        // share; none for a tree run.
        let view = match &accepted.execution {
            AcceptedExecution::Engine(admitted) => Some(AssignmentRunView::new(
                admitted.workflow(),
                admitted.execution().limits().maximum_parallel_steps().get(),
            )),
            AcceptedExecution::Tree(_) => None,
        };
        self.hold(HeldAssignment::Running(Box::new(RunningAssignment {
            identity: accepted.identity.clone(),
            cancellation,
            assignment_stop: assignment_stop.clone(),
            tree_shutdown,
            start_authority,
            infrastructure_interruption,
            record_shutdown_deadline,
            workflow_git,
            engine_terminal: Arc::clone(&engine_terminal),
            workspace_release: None,
            run_event: run_event.clone(),
            // The held assignment, not the execution, holds its grant
            // tokens until the assignment ends.
            grant_tokens: accepted.grant_tokens.take(),
            cloud_waits,
            activity: match &accepted.execution {
                AcceptedExecution::Tree(tree) => Some(Arc::clone(tree.activity())),
                AcceptedExecution::Engine(_) => None,
            },
            view: view.clone(),
        })));
        let job = ExecutionJob::new(
            *accepted,
            self.outbox.clone(),
            self.artifact_delivery.clone(),
            self.event_sender.clone(),
            engine_terminal,
            run_event,
            ExecutionAuthority {
                assignment_stop,
                start_authority: start_authority_receiver,
                infrastructure_interruption: infrastructure_interruption_receiver,
                command_fence: Arc::clone(self.tree_run.fence()),
            },
        );
        // The engine of a single-workflow run holds its steps while the monitor's reading is
        // low; without a monitor the reading is empty and holds none.
        let job = job
            .with_start_gate(Arc::new(self.disk_reading.clone()))
            .with_step_fence(self.tree_run.step_fence());
        Ok(Some(match view {
            Some(view) => job.feeding(view),
            None => job,
        }))
    }

    pub(super) fn matching_decision_index(
        &self,
        assignment_id: &str,
        run_id: &str,
        attempt_id: &str,
    ) -> Result<Option<usize>, AssignmentManagerFailure> {
        let Some(index) = self
            .decisions
            .iter()
            .position(|decision| decision.offer.assignment_id == assignment_id)
        else {
            return Ok(None);
        };
        let decision = &self.decisions[index];
        if decision.offer.run_id != run_id || decision.offer.attempt_id != attempt_id {
            return Err(AssignmentManagerFailure::ConflictingOffer);
        }
        Ok(Some(index))
    }

    pub(in crate::service) fn handle_start_authorized(
        &mut self,
        authorization: AssignmentStartAuthorization,
    ) -> Result<(), AssignmentManagerFailure> {
        self.drain_events();
        if self.cancellation_uses_effect_id(&authorization.effect_id) {
            return Err(AssignmentManagerFailure::ConflictingOffer);
        }
        if self.decisions.iter().any(|decision| {
            decision.offer.effect_id == authorization.effect_id
                || decision
                    .start
                    .as_ref()
                    .is_some_and(|start| start.effect_id == authorization.effect_id)
        }) {
            return Err(AssignmentManagerFailure::ConflictingOffer);
        }
        if let Some(known) = self.decisions.iter().find_map(|decision| {
            decision
                .start_authorization
                .as_ref()
                .filter(|known| known.effect_id == authorization.effect_id)
        }) {
            return if known == &authorization {
                Ok(())
            } else {
                Err(AssignmentManagerFailure::ConflictingOffer)
            };
        }
        let Some(index) = self.matching_decision_index(
            &authorization.assignment_id,
            &authorization.run_id,
            &authorization.attempt_id,
        )?
        else {
            return Ok(());
        };
        let decision = &self.decisions[index];
        if decision.start.is_none() || decision.start_authorization.is_some() {
            return Err(AssignmentManagerFailure::ConflictingOffer);
        }
        self.decisions[index].start_authorization = Some(authorization.clone());
        if let Some(running) = self.running(&authorization.assignment_id)
            && running.identity.run_id == authorization.run_id
            && running.identity.attempt_id == authorization.attempt_id
            && !self.has_pending_pre_execution_cancellation(&authorization.assignment_id)
            && !self
                .outbox
                .assignment_is_stopped(&authorization.assignment_id)
        {
            if let Some(recorder) = &self.recorder {
                running
                    .run_event
                    .start(recorder, &running.identity, &self.runner_id);
            }
            running.start_authority.send_replace(true);
        }
        Ok(())
    }

    pub(in crate::service) fn handle_release(
        &mut self,
        release: AssignmentRelease,
    ) -> Result<(), AssignmentManagerFailure> {
        self.drain_events();
        if self.cancellation_uses_effect_id(&release.effect_id) {
            return Err(AssignmentManagerFailure::ConflictingOffer);
        }
        if let Some(known) = self
            .releases
            .iter()
            .find(|known| known.effect_id == release.effect_id)
        {
            return if known == &release {
                Ok(())
            } else {
                Err(AssignmentManagerFailure::ConflictingOffer)
            };
        }
        let retained_conflict = self.decisions.iter().any(|decision| {
            decision.offer.assignment_id == release.assignment_id
                && (decision.offer.run_id != release.run_id
                    || decision.offer.attempt_id != release.attempt_id)
        });
        if retained_conflict {
            return Err(AssignmentManagerFailure::ConflictingOffer);
        }
        let held_identity = match self.held.get(&release.assignment_id) {
            Some(HeldAssignment::Preparing(preparing)) => {
                Some((&preparing.offer.run_id, &preparing.offer.attempt_id))
            }
            Some(HeldAssignment::Accepted(accepted)) => {
                Some((&accepted.identity.run_id, &accepted.identity.attempt_id))
            }
            Some(HeldAssignment::Running(running)) => {
                Some((&running.identity.run_id, &running.identity.attempt_id))
            }
            Some(HeldAssignment::Finishing(finishing)) => {
                Some((&finishing.identity.run_id, &finishing.identity.attempt_id))
            }
            Some(HeldAssignment::Releasing(_)) | None => None,
        };
        if held_identity.is_some_and(|(run_id, attempt_id)| {
            run_id != &release.run_id || attempt_id != &release.attempt_id
        }) {
            return Err(AssignmentManagerFailure::ConflictingOffer);
        }
        self.retain_release(release.clone());
        let assignment_id = release.assignment_id.as_str();
        let run_id = release.run_id.as_str();
        let attempt_id = release.attempt_id.as_str();
        if let Some(preparing) = self.preparing(assignment_id) {
            if preparing.offer.run_id != run_id || preparing.offer.attempt_id != attempt_id {
                return Err(AssignmentManagerFailure::ConflictingOffer);
            }
            let Some(mut preparing) = self.take_held(assignment_id, HeldAssignment::preparing)
            else {
                return Err(AssignmentManagerFailure::ConflictingOffer);
            };
            preparing.cancellation.cancel();
            if let Some(event) = preparing.preparation_event.take() {
                event.finish(TelemetryOutcome::Cancelled);
            }
            let offer = preparing.offer.clone();
            let decline =
                AssignmentDecline::RunnerUnable(RunnerUnableReason::SourceServiceUnavailable);
            self.reject_offered_run(assignment_id, &preparing.run_event, &decline);
            let response = rejected(&offer, decline);
            if let Err(failure) = self.retain_decision(offer, response) {
                self.notify_run_ended();
                return Err(failure);
            }
            self.retire_assignment_observations(assignment_id);
            if let Some(root) = preparing.root.take() {
                self.begin_assignment_cleanup(
                    assignment_id.to_owned(),
                    root,
                    ProcessQuiescence::Proven,
                    ReleaseAfter::Idle,
                );
            } else {
                self.hold(HeldAssignment::Preparing(preparing));
            }
            return Ok(());
        }
        if let Some(accepted) = self.take_held(assignment_id, HeldAssignment::accepted) {
            self.retire_assignment_observations(assignment_id);
            self.begin_assignment_cleanup(
                assignment_id.to_owned(),
                accepted.root,
                ProcessQuiescence::Proven,
                ReleaseAfter::Idle,
            );
            return Ok(());
        }
        Ok(())
    }

    pub(super) fn stop_welcome_assignment(&mut self, assignment_id: &str) {
        self.finish_welcome_assignment(assignment_id, false);
    }

    pub(super) fn drop_welcome_assignment(&mut self, assignment_id: &str) {
        self.finish_welcome_assignment(assignment_id, true);
    }

    fn finish_welcome_assignment(&mut self, assignment_id: &str, drop_workspace: bool) {
        // Fence producers first. A running job can enqueue concurrently with reconciliation.
        let held = self.held.remove(assignment_id);
        if held.is_some() {
            if drop_workspace {
                self.outbox.drop_assignment(assignment_id);
            } else {
                self.outbox.stop_assignment(assignment_id);
            }
        }
        self.retire_assignment_observations(assignment_id);
        let Some(held) = held else {
            if self.reporting.remove(assignment_id).is_some() {
                self.notify_run_ended();
            }
            return;
        };
        let preparing_disposition = self.welcome_preparation_disposition(assignment_id);
        match held {
            HeldAssignment::Preparing(mut preparing) => {
                preparing.cancellation.cancel();
                if let Some(event) = preparing.preparation_event.take() {
                    event.finish(TelemetryOutcome::Cancelled);
                }
                if let Some(root) = preparing.root.take() {
                    self.begin_assignment_finalization(
                        assignment_id.to_owned(),
                        root,
                        ProcessQuiescence::Proven,
                        preparing_disposition,
                        ReleaseAfter::Idle,
                    );
                } else {
                    // The preparation worker still owns the possible workspace.
                    self.hold(HeldAssignment::Preparing(preparing));
                }
            }
            HeldAssignment::Accepted(accepted) => {
                self.begin_assignment_finalization(
                    assignment_id.to_owned(),
                    accepted.root,
                    ProcessQuiescence::Proven,
                    preparing_disposition,
                    ReleaseAfter::Idle,
                );
            }
            HeldAssignment::Running(running) => {
                // Cloud has settled this assignment. End the local work before cleanup.
                running.assignment_stop.cancel();
                if let Some(workflow_git) = &running.workflow_git {
                    disable_workflow_git_off_thread(workflow_git);
                }
                running.interrupt_for_shutdown(InfrastructureInterruption::RunnerShutdown);
                running
                    .cancellation
                    .request_cancellation(CancellationReason::RunnerShutdown);
                self.hold(HeldAssignment::Running(running));
            }
            HeldAssignment::Finishing(finishing) => {
                let disposition = self
                    .outbox
                    .stopped_workspace_disposition(assignment_id)
                    .unwrap_or(WorkspaceDisposition::Retain(RetentionReason::Interrupted));
                self.cleanup_retained_root(
                    assignment_id.to_owned(),
                    finishing.root,
                    ProcessQuiescence::Proven,
                    disposition,
                    ReleaseAfter::Idle,
                );
            }
            HeldAssignment::Releasing(mut releasing) => {
                releasing.after = ReleaseAfter::Idle;
                self.hold(HeldAssignment::Releasing(releasing));
            }
        }
    }

    pub(super) fn welcome_preparation_disposition(
        &self,
        assignment_id: &str,
    ) -> WorkspaceDisposition {
        match self.outbox.stopped_workspace_disposition(assignment_id) {
            Some(WorkspaceDisposition::Remove) => WorkspaceDisposition::Remove,
            _ => WorkspaceDisposition::Retain(RetentionReason::Failed),
        }
    }

    #[cfg(test)]
    pub(in crate::service) fn pending_observations(
        &mut self,
        in_flight: &BTreeSet<u64>,
        limit: usize,
    ) -> Vec<PendingAssignmentObservation> {
        self.read_pending_observations(in_flight, limit).unwrap()
    }

    pub(in crate::service) fn read_pending_observations(
        &mut self,
        in_flight: &BTreeSet<u64>,
        limit: usize,
    ) -> Result<Vec<PendingAssignmentObservation>, OutboxFailure> {
        self.drain_events();
        self.outbox.read_pending(in_flight, limit)
    }

    pub(in crate::service) fn acknowledge_observation(&mut self, id: u64) {
        self.drain_events();
        let Some(observation) = self.outbox.acknowledge(id) else {
            return;
        };
        if let Some(delivery_id) = observation.confirmation_delivery_id {
            self.artifact_delivery
                .acknowledged_result_confirmation(delivery_id);
        }
        if let Some(retained) = self
            .cancellations
            .iter_mut()
            .find(|retained| retained.observation_id == Some(id))
        {
            retained.observation_id = None;
        }
        if let Some(retained) = self
            .decisions
            .iter_mut()
            .find(|retained| retained.response_observation_id == Some(id))
        {
            retained.response_observation_id = None;
        }
        if observation.terminal {
            self.cleanup_failure_reports.remove(&id);
            if let Some(HeldAssignment::Releasing(releasing)) =
                self.held.get_mut(&observation.assignment_id)
                && matches!(releasing.after, ReleaseAfter::Reporting(_))
            {
                releasing.after = ReleaseAfter::Idle;
            }
            self.finish_run_event(&observation.assignment_id, None);
            let finished = self.held.values().find_map(|held| match held {
                HeldAssignment::Finishing(finishing) if finishing.final_observation_id == id => {
                    Some(finishing.identity.assignment_id.clone())
                }
                _ => None,
            });
            if let Some(assignment_id) = finished {
                let Some(finishing) = self.take_held(&assignment_id, HeldAssignment::finishing)
                else {
                    return;
                };
                self.reporting.remove(&assignment_id);
                self.notify_run_ended();
                if let Some(root) = finishing.root {
                    self.begin_assignment_finalization(
                        finishing.identity.assignment_id,
                        root,
                        ProcessQuiescence::Proven,
                        finishing.workspace_disposition,
                        ReleaseAfter::Idle,
                    );
                }
            } else if self.reporting.remove(&observation.assignment_id).is_some() {
                self.notify_run_ended();
            }
        }
        self.outbox.wake();
    }

    pub(in crate::service) fn retain_observation_frame(
        &self,
        id: u64,
        observation: &AssignmentObservation,
        retained_frame: &RetainedObservationFrame,
    ) -> Result<(), OutboxFailure> {
        self.outbox.retain_frame(id, observation, retained_frame)
    }

    pub(in crate::service) fn claim_observation_for_send(&self, id: u64) -> bool {
        self.outbox.claim_for_transport(id)
    }

    pub(in crate::service) fn mark_observation_encoded(&self, id: u64) {
        self.outbox.mark_encoded(id);
        self.outbox.wake();
    }

    pub(in crate::service) fn handle_artifact_response(
        &mut self,
        observation_id: u64,
        delivery_id: u64,
        response: ArtifactCloudResponse,
    ) -> Result<(), ArtifactDeliveryProtocolFailure> {
        self.drain_events();
        let acknowledged = self.outbox.contains(observation_id);
        if !acknowledged && response.request_kind() != ArtifactRequestKind::ConfirmResult {
            return Err(ArtifactDeliveryProtocolFailure);
        }
        self.artifact_delivery
            .handle_response(delivery_id, response)?;
        if acknowledged {
            self.outbox.acknowledge(observation_id);
        }
        Ok(())
    }

    pub(in crate::service) fn finish_transport(&mut self) {
        self.drain_events();
        let removed = self.outbox.finish_transport();
        for decision in &mut self.decisions {
            if decision
                .response_observation_id
                .is_some_and(|id| removed.contains(&id))
            {
                decision.response_observation_id = None;
            }
        }
        for cancellation in &mut self.cancellations {
            if cancellation
                .observation_id
                .is_some_and(|id| removed.contains(&id))
            {
                cancellation.observation_id = None;
            }
        }
    }

    /// The hold count at the start of an idle interval, after any pending transitions.
    pub(in crate::service) fn idle_holds(&mut self) -> Option<u64> {
        self.drain_events();
        (self.held.is_empty() && self.reporting.is_empty() && self.deferred_successor.is_none())
            .then_some(self.holds)
    }

    /// Fence new admissions only if the whole interval was idle and replay is caught up.
    pub(in crate::service) fn begin_idle_shutdown(
        &mut self,
        holds: u64,
    ) -> Result<bool, AssignmentManagerFailure> {
        if self.idle_holds() != Some(holds)
            || self.shutting_down
            || self.cleanup_failed
            || !self.outbox.replay_obligations_dispatched()
        {
            return Ok(false);
        }
        self.interrupt_held(None)?;
        Ok(true)
    }

    pub(in crate::service) fn begin_shutdown(&mut self) -> Result<(), AssignmentManagerFailure> {
        self.drain_events();
        self.authority_shutdown = false;
        self.interrupt_held(None)
    }

    pub(in crate::service) fn begin_graceful_shutdown(
        &mut self,
        stop_at: Instant,
        connected: bool,
    ) -> Result<(), AssignmentManagerFailure> {
        self.stop_at = Some(stop_at);
        self.stopping_notice_pending = connected;
        self.begin_shutdown()
    }

    pub(in crate::service) fn stop_at(&self) -> Option<Instant> {
        self.stop_at
    }

    pub(in crate::service) fn stopping_notice_pending(&self) -> bool {
        self.stopping_notice_pending
    }

    pub(in crate::service) fn stopping_notice_sent(&mut self) {
        self.stopping_notice_pending = false;
        self.outbox.wake();
    }

    pub(in crate::service) fn begin_authority_shutdown(
        &mut self,
    ) -> Result<(), AssignmentManagerFailure> {
        self.drain_events();
        self.deferred_successor = None;
        if !self.shutting_down {
            self.authority_shutdown = true;
        }
        // Cloud withdrew the unaccepted offers. Give them up and keep delivering the
        // reports of runs Cloud already knows this runner holds.
        let preparing: Vec<_> = self
            .held
            .values()
            .filter(|held| matches!(held, HeldAssignment::Preparing(_)))
            .map(|held| held.assignment_id().to_owned())
            .collect();
        for assignment_id in preparing {
            self.outbox.stop_assignment(&assignment_id);
            self.retire_assignment_observations(&assignment_id);
        }
        let stop_at = self.sleeper.now() + self.stop_within.min(AUTHORITY_STOP_WITHIN);
        let result = self.interrupt_held(Some(stop_at));
        self.finish_authority_shutdown();
        result
    }

    pub(super) fn finish_authority_shutdown(&mut self) {
        if self.authority_shutdown && self.held.is_empty() {
            self.authority_shutdown = false;
            self.shutting_down = false;
            self.shutdown_cleanup_deadline = None;
        }
    }

    pub(in crate::service) fn begin_refusal_shutdown(
        &mut self,
    ) -> Result<BTreeSet<String>, AssignmentManagerFailure> {
        self.drain_events();
        self.deferred_successor = None;
        let assignments: BTreeSet<_> = self
            .held
            .keys()
            .chain(self.reporting.keys())
            .cloned()
            .collect();
        for assignment_id in &assignments {
            self.outbox.stop_assignment(assignment_id);
            self.retire_assignment_observations(assignment_id);
            if self.reporting.remove(assignment_id).is_some() {
                self.notify_run_ended();
            }
        }
        self.begin_shutdown()?;
        Ok(assignments)
    }

    pub(in crate::service) fn refusal_shutdown_complete(
        &mut self,
        assignments: &BTreeSet<String>,
        keep_shutting_down: bool,
    ) -> bool {
        self.drain_events();
        if !self.held.is_empty() {
            return false;
        }
        // A refused connection cannot deliver the reports queued while stopping.
        self.outbox.discard_refused_observations(assignments);
        if !keep_shutting_down {
            self.shutting_down = false;
            self.shutdown_cleanup_deadline = None;
        }
        true
    }

    /// Once a failed cleanup has fenced the boot, interrupts every assignment it still holds
    /// as a graceful stop does, once, so the exit the fence leads to waits for them. One
    /// that only releases its root holds no process.
    pub(super) fn interrupt_held_after_cleanup_failure(&mut self) {
        if !self.cleanup_failed
            || self.shutting_down
            || self
                .held
                .values()
                .all(|held| matches!(held, HeldAssignment::Releasing(_)))
        {
            return;
        }
        // Any other failure gave up an assignment whose report could not be queued, its run
        // recorded `aborted`; the others are interrupted all the same.
        let _ = self.interrupt_held(None);
    }

    /// Applies the runner's shutdown to every held assignment.
    fn interrupt_held(
        &mut self,
        authority_stop_at: Option<Instant>,
    ) -> Result<(), AssignmentManagerFailure> {
        let cleanup_deadline = self.shutdown_cleanup_deadline.unwrap_or_else(|| {
            let stop_at = self
                .stop_at
                .or(authority_stop_at)
                .unwrap_or_else(|| self.sleeper.now() + self.stop_within);
            TokioInstant::from_std(stop_at - super::super::SHUTDOWN_CLEANUP_RESERVE)
        });
        if self.shutdown_cleanup_deadline.is_none() {
            for (&id, assignment_id) in &self.cleanup_failure_reports {
                self.start_final_grace(assignment_id.clone(), id, cleanup_deadline, false);
            }
        }
        self.shutdown_cleanup_deadline = Some(cleanup_deadline);
        self.shutting_down = true;
        let interruption = if authority_stop_at.is_some() {
            InfrastructureInterruption::AuthorityWithdrawn
        } else {
            InfrastructureInterruption::RunnerShutdown
        };
        let mut failure = None;
        let held: Vec<String> = self.held.keys().cloned().collect();
        for assignment_id in held {
            if let Err(error) = self.shut_down_held(&assignment_id, cleanup_deadline, interruption)
            {
                failure.get_or_insert(error);
            }
        }
        if let Some(failure) = failure {
            return Err(failure);
        }
        self.outbox.wake();
        Ok(())
    }

    /// Applies the runner's shutdown to the assignment held under `assignment_id`, as its
    /// state calls for.
    fn shut_down_held(
        &mut self,
        assignment_id: &str,
        cleanup_deadline: TokioInstant,
        interruption: InfrastructureInterruption,
    ) -> Result<(), AssignmentManagerFailure> {
        let Some(held) = self.held.remove(assignment_id) else {
            return Ok(());
        };
        match held {
            HeldAssignment::Preparing(mut preparing) => {
                preparing.cancellation.cancel();
                // A withdrawn offer brings no prepare, release or expiry, so nothing
                // else would give up an offer whose root is ready.
                let stopped_root = if self.outbox.assignment_is_stopped(assignment_id) {
                    preparing.root.take()
                } else {
                    None
                };
                if let Some(root) = stopped_root {
                    if let Some(event) = preparing.preparation_event.take() {
                        event.finish(TelemetryOutcome::Cancelled);
                    }
                    self.finish_offered_run(assignment_id, &preparing.run_event, "aborted");
                    self.begin_assignment_cleanup(
                        assignment_id.to_owned(),
                        root,
                        ProcessQuiescence::Proven,
                        ReleaseAfter::Idle,
                    );
                    return Ok(());
                }
                let detached_root_preparation = preparing.root.is_none()
                    && preparing.prepare_effect_id.is_none()
                    && preparing
                        .root_preparation
                        .as_ref()
                        .is_some_and(|handoff| handoff.detach());
                if detached_root_preparation {
                    self.notify_run_ended();
                    // The offer is given up unanswered.
                    self.finish_offered_run(
                        &preparing.offer.assignment_id,
                        &preparing.run_event,
                        "aborted",
                    );
                } else {
                    self.hold(HeldAssignment::Preparing(preparing));
                }
            }
            HeldAssignment::Accepted(accepted) => {
                let identity = accepted.identity.clone();
                if self.outbox.assignment_is_stopped(assignment_id) {
                    self.cleanup_retained_root(
                        assignment_id.to_owned(),
                        Some(accepted.root),
                        ProcessQuiescence::Proven,
                        WorkspaceDisposition::Retain(RetentionReason::Interrupted),
                        ReleaseAfter::Idle,
                    );
                } else {
                    self.finish_before_execution(identity, accepted.root, cleanup_deadline)?;
                }
            }
            HeldAssignment::Running(running) => {
                running.interrupt_for_shutdown(interruption);
                if interruption == InfrastructureInterruption::AuthorityWithdrawn {
                    self.artifact_delivery.cancel_assignment(assignment_id);
                    self.outbox.fence_artifact_requests(assignment_id);
                }
                if let Some(deadline) = &running.record_shutdown_deadline {
                    deadline.send_replace(Some(cleanup_deadline));
                }
                if let Some(workflow_git) = &running.workflow_git {
                    disable_workflow_git_off_thread(workflow_git);
                }
                running
                    .cancellation
                    .request_cancellation(CancellationReason::RunnerShutdown);
                if self.outbox.assignment_is_stopped(assignment_id) {
                    running.assignment_stop.cancel();
                }
                self.hold(HeldAssignment::Running(running));
            }
            HeldAssignment::Finishing(finishing) => {
                if self.outbox.assignment_is_stopped(assignment_id) {
                    self.cleanup_retained_root(
                        assignment_id.to_owned(),
                        finishing.root,
                        ProcessQuiescence::Proven,
                        WorkspaceDisposition::Retain(RetentionReason::Interrupted),
                        ReleaseAfter::Idle,
                    );
                    return Ok(());
                }
                self.start_final_grace(
                    finishing.identity.assignment_id.clone(),
                    finishing.final_observation_id,
                    cleanup_deadline,
                    false,
                );
                self.hold(HeldAssignment::Finishing(finishing));
            }
            HeldAssignment::Releasing(mut releasing) => {
                if self.outbox.assignment_is_stopped(assignment_id) {
                    releasing.after = ReleaseAfter::Idle;
                }
                self.hold(HeldAssignment::Releasing(releasing));
            }
        }
        Ok(())
    }
}
