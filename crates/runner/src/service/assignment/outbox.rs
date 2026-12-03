use super::*;
use std::fs::{self, File};
use std::io::{BufRead as _, BufReader, BufWriter, Read as _, Write as _};
use std::path::PathBuf;

pub(super) struct ObservationEntry {
    pub(super) assignment_id: String,
    pub(super) terminal: bool,
    pub(super) confirmation_delivery_id: Option<u64>,
    optional: bool,
    condition: bool,
    continuation_ready: bool,
    workspace_retention: bool,
    artifact_request: bool,
    encoded_bytes: usize,
    replayable: bool,
    encoded: bool,
    transport_owned: bool,
    retained: bool,
}

pub(super) struct ObservationOutboxState {
    pub(super) entries: BTreeMap<u64, ObservationEntry>,
    next_id: u64,
    acknowledged_ready: BTreeSet<u64>,
    stopped_assignments: BTreeMap<String, WorkspaceDisposition>,
}

#[derive(Clone)]
pub(in crate::service) struct ObservationOutbox {
    state: Arc<Mutex<ObservationOutboxState>>,
    changed: Arc<Notify>,
    directory: PathBuf,
    sleeper: Arc<dyn Sleeper>,
    pub(super) events: Arc<EventLog>,
    recorder: Option<Arc<crate::telemetry::Recorder>>,
    // Removes a queue directory this handle owns once every clone is dropped. The
    // work root owns the serving runner's queue, so that queue holds none.
    _owned_directory: Option<Arc<tempfile::TempDir>>,
}

impl ObservationOutbox {
    #[cfg(test)]
    pub(in crate::service) fn new() -> Self {
        let temporary = Arc::new(tempfile::tempdir().unwrap());
        let directory = temporary.path().join("queue");
        fs::create_dir(&directory).unwrap();
        Self {
            _owned_directory: Some(temporary),
            ..Self::in_directory(
                directory,
                Arc::new(EventLog::new()),
                None,
                crate::service::test_support::fixture_sleeper(),
            )
        }
    }

    pub(super) fn in_directory(
        directory: PathBuf,
        events: Arc<EventLog>,
        recorder: Option<Arc<crate::telemetry::Recorder>>,
        sleeper: Arc<dyn Sleeper>,
    ) -> Self {
        Self {
            state: Arc::new(Mutex::new(ObservationOutboxState {
                entries: BTreeMap::new(),
                next_id: 1,
                acknowledged_ready: BTreeSet::new(),
                stopped_assignments: BTreeMap::new(),
            })),
            changed: Arc::new(Notify::new()),
            directory,
            sleeper,
            events,
            recorder,
            _owned_directory: None,
        }
    }

    pub(super) fn reserve(&self, transition_entries: usize) -> usize {
        // The carried capacity still gives the execution budget. The queue writes
        // entries as they arrive, so admission needs no space in the queue itself.
        transition_entries
    }

    pub(in crate::service) fn enqueue_execution(
        &self,
        assignment_id: &str,
        attempt_id: &str,
        report: ExecutionReport,
    ) -> Result<u64, OutboxFailure> {
        let occurred_at = self
            .sleeper
            .utc_now()
            .format(&time::format_description::well_known::Rfc3339)
            .map_err(|_| OutboxFailure::Encoding)?;
        self.enqueue(AssignmentObservation::Execution {
            assignment_id: assignment_id.to_owned(),
            attempt_id: attempt_id.to_owned(),
            occurred_at,
            report,
        })
    }

    pub(in crate::service) fn enqueue(
        &self,
        observation: AssignmentObservation,
    ) -> Result<u64, OutboxFailure> {
        let entry = ObservationEntry {
            assignment_id: observation.assignment_id().to_owned(),
            terminal: observation.is_terminal(),
            confirmation_delivery_id: match &observation {
                AssignmentObservation::Artifact {
                    delivery_id,
                    request: ArtifactRequest::ConfirmResult { .. },
                } => Some(*delivery_id),
                _ => None,
            },
            optional: observation.is_optional(),
            condition: observation.is_condition_evidence_transition(),
            continuation_ready: matches!(
                observation,
                AssignmentObservation::ContinuationReady { .. }
            ),
            workspace_retention: matches!(
                observation,
                AssignmentObservation::WorkspaceRetention { .. }
            ),
            artifact_request: matches!(observation, AssignmentObservation::Artifact { .. }),
            encoded_bytes: encoded_observation_bytes(&observation, maximum_runner_envelope())?,
            replayable: true,
            encoded: false,
            transport_owned: false,
            retained: false,
        };
        let maximum_frame_bytes = if entry.terminal {
            MAXIMUM_TERMINAL_FRAME_BYTES
        } else if entry.condition {
            MAXIMUM_CONDITION_TRANSITION_FRAME_BYTES
        } else {
            MAXIMUM_ORDINARY_FRAME_BYTES
        };
        if entry.encoded_bytes > maximum_frame_bytes {
            return Err(OutboxFailure::Encoding);
        }

        let mut state = self.lock();
        if state.stopped_assignments.contains_key(&entry.assignment_id)
            && !entry.workspace_retention
        {
            // A winding-down producer may still report progress. Advance the local
            // observation ID without recording a frame or consuming a wire sequence.
            return state.allocate_id();
        }
        if entry.terminal
            && state
                .entries
                .values()
                .any(|queued| queued.terminal && queued.assignment_id == entry.assignment_id)
        {
            return Err(OutboxFailure::Capacity);
        }
        let id = state.allocate_id()?;
        self.write_entry(id, &observation, None)?;
        state.entries.insert(id, entry);
        drop(state);
        self.changed.notify_waiters();
        Ok(id)
    }

    #[cfg(test)]
    pub(in crate::service) fn pending(
        &self,
        in_flight: &BTreeSet<u64>,
        limit: usize,
    ) -> Vec<PendingAssignmentObservation> {
        self.read_pending(in_flight, limit).unwrap()
    }

    pub(super) fn read_pending(
        &self,
        in_flight: &BTreeSet<u64>,
        limit: usize,
    ) -> Result<Vec<PendingAssignmentObservation>, OutboxFailure> {
        self.lock()
            .entries
            .iter()
            .filter(|(id, entry)| {
                entry.replayable
                    && !entry.encoded
                    && !entry.transport_owned
                    && !in_flight.contains(id)
            })
            .take(limit)
            .map(|(&id, entry)| self.read_entry(id, entry))
            .collect()
    }

    pub(super) fn acknowledge(&self, id: u64) -> Option<ObservationEntry> {
        let mut state = self.lock();
        let entry = state.entries.remove(&id)?;
        if entry.replayable {
            self.remove_entry_file(id);
        }
        if entry.continuation_ready {
            state.acknowledged_ready.insert(id);
            drop(state);
            self.changed.notify_waiters();
        }
        Some(entry)
    }

    pub(super) async fn wait_for_continuation_ready(
        &self,
        id: u64,
        deadline: PreparationDeadline,
        cancellation: &CaptureCancellation,
        sleeper: &dyn Sleeper,
    ) -> Result<(), AssignmentDecline> {
        loop {
            let mut notified = std::pin::pin!(self.changed.notified());
            notified.as_mut().enable();
            if cancellation.is_cancelled() {
                return Err(environment_unavailable());
            }
            {
                let mut state = self.lock();
                if state.acknowledged_ready.remove(&id) {
                    return Ok(());
                }
                if !state.entries.get(&id).is_some_and(|entry| entry.replayable) {
                    return Err(environment_unavailable());
                }
            }
            if cancellation.is_cancelled() {
                return Err(environment_unavailable());
            }
            let remaining = deadline
                .remaining_at(sleeper.now())
                .ok_or_else(environment_unavailable)?;
            let expiry = sleeper.sleep(remaining);
            tokio::pin!(expiry);
            tokio::select! {
                biased;
                () = cancellation.cancelled() => return Err(environment_unavailable()),
                () = notified => {},
                () = &mut expiry => return Err(environment_unavailable()),
            }
        }
    }

    pub(super) fn claim_for_transport(&self, id: u64) -> bool {
        let mut state = self.lock();
        let Some(entry) = state.entries.get_mut(&id) else {
            return false;
        };
        if !entry.replayable || entry.encoded || entry.transport_owned {
            return false;
        }
        entry.transport_owned = true;
        true
    }

    pub(super) fn retain_frame(
        &self,
        id: u64,
        observation: &AssignmentObservation,
        frame: &RetainedObservationFrame,
    ) -> Result<(), OutboxFailure> {
        if let Some(entry) = self.lock().entries.get_mut(&id)
            && entry.replayable
            && !entry.retained
        {
            self.write_entry(id, observation, Some(frame))?;
            entry.encoded_bytes = frame.encoded.len();
            entry.retained = true;
        }
        Ok(())
    }

    pub(super) fn mark_encoded(&self, id: u64) {
        if let Some(entry) = self.lock().entries.get_mut(&id) {
            entry.encoded = true;
        }
    }

    pub(super) fn stop_assignment(&self, assignment_id: &str) {
        self.lock()
            .stopped_assignments
            .entry(assignment_id.to_owned())
            .or_insert(WorkspaceDisposition::Retain(RetentionReason::Interrupted));
    }

    pub(super) fn drop_assignment(&self, assignment_id: &str) {
        self.lock()
            .stopped_assignments
            .insert(assignment_id.to_owned(), WorkspaceDisposition::Remove);
    }

    pub(super) fn discard_refused_observations(&self, assignments: &BTreeSet<String>) {
        self.lock().entries.retain(|id, entry| {
            if !assignments.contains(&entry.assignment_id) {
                return true;
            }
            self.remove_entry_file(*id);
            false
        });
    }

    pub(super) fn assignment_is_stopped(&self, assignment_id: &str) -> bool {
        self.stopped_workspace_disposition(assignment_id).is_some()
    }

    pub(super) fn stopped_workspace_disposition(
        &self,
        assignment_id: &str,
    ) -> Option<WorkspaceDisposition> {
        self.lock().stopped_assignments.get(assignment_id).copied()
    }

    pub(super) fn forget_stopped_assignments(&self, still_held: impl Fn(&str) -> bool) {
        self.lock()
            .stopped_assignments
            .retain(|id, _| still_held(id));
    }

    pub(super) fn fence_assignment(&self, assignment_id: &str) -> Vec<u64> {
        self.fence_observations(assignment_id, |entry| !entry.workspace_retention)
    }

    pub(super) fn fence_artifact_requests(&self, assignment_id: &str) {
        self.fence_observations(assignment_id, |entry| entry.artifact_request);
    }

    fn fence_observations(
        &self,
        assignment_id: &str,
        fence: impl Fn(&ObservationEntry) -> bool,
    ) -> Vec<u64> {
        let mut state = self.lock();
        let mut fenced = Vec::new();
        state.entries.retain(|id, entry| {
            if entry.assignment_id != assignment_id || !fence(entry) {
                return true;
            }
            if entry.replayable {
                self.remove_entry_file(*id);
                entry.replayable = false;
            }
            fenced.push(*id);
            // The transport can still acknowledge a frame it owns. Keep only its
            // bookkeeping until that happens or this connection ends.
            entry.encoded || entry.transport_owned
        });
        drop(state);
        self.changed.notify_waiters();
        fenced
    }

    pub(in crate::service) fn finish_transport(&self) -> BTreeSet<u64> {
        let mut state = self.lock();
        let mut removed = BTreeSet::new();
        state.entries.retain(|id, entry| {
            if !entry.replayable {
                removed.insert(*id);
                return false;
            }
            entry.encoded = false;
            entry.transport_owned = false;
            true
        });
        removed
    }

    pub(super) fn contains(&self, id: u64) -> bool {
        self.lock().entries.contains_key(&id)
    }

    /// Every replayable observation has reached a session.
    pub(super) fn replay_obligations_dispatched(&self) -> bool {
        self.lock()
            .entries
            .values()
            .filter(|entry| entry.replayable)
            .all(|entry| entry.encoded)
    }

    pub(in crate::service) fn notification(&self) -> Arc<Notify> {
        Arc::clone(&self.changed)
    }

    pub(in crate::service) fn wake(&self) {
        self.changed.notify_waiters();
    }

    pub(super) fn lock(&self) -> std::sync::MutexGuard<'_, ObservationOutboxState> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn entry_path(&self, id: u64) -> PathBuf {
        self.directory.join(id.to_string())
    }

    // A single replacement commits both the report and its retained frame. The
    // frame's UTF-8 bytes follow the envelope without JSON string escaping.
    fn write_entry(
        &self,
        id: u64,
        observation: &AssignmentObservation,
        frame: Option<&RetainedObservationFrame>,
    ) -> Result<(), OutboxFailure> {
        let mut file =
            tempfile::NamedTempFile::new_in(&self.directory).map_err(|_| self.refuse_write())?;
        let mut writer = BufWriter::new(file.as_file_mut());
        let result = (|| -> std::io::Result<()> {
            serde_json::to_writer(&mut writer, observation)?;
            writer.write_all(b"\n")?;
            if let Some(frame) = frame {
                serde_json::to_writer(&mut writer, &frame.envelope)?;
                writer.write_all(b"\n")?;
                writer.write_all(frame.encoded.as_bytes())?;
            }
            writer.flush()
        })();
        drop(writer);
        result.map_err(|_| self.refuse_write())?;
        file.persist(self.entry_path(id))
            .map_err(|_| self.refuse_write())?;
        Ok(())
    }

    fn refuse_write(&self) -> OutboxFailure {
        self.events.record(LoggedEvent::ObservationRefused);
        OutboxFailure::Capacity
    }

    fn read_entry(
        &self,
        id: u64,
        entry: &ObservationEntry,
    ) -> Result<PendingAssignmentObservation, OutboxFailure> {
        use rustix::fs::{Mode, OFlags};
        let descriptor = rustix::fs::open(
            self.entry_path(id),
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
            Mode::empty(),
        )
        .map_err(|_| OutboxFailure::Capacity)?;
        let file = File::from(descriptor);
        if !file.metadata().is_ok_and(|metadata| metadata.is_file()) {
            return Err(OutboxFailure::Capacity);
        }
        let mut reader = BufReader::new(file);
        let mut line = Vec::new();
        reader
            .read_until(b'\n', &mut line)
            .map_err(|_| OutboxFailure::Capacity)?;
        let observation: AssignmentObservation =
            serde_json::from_slice(&line).map_err(|_| OutboxFailure::Capacity)?;
        if observation.assignment_id() != entry.assignment_id
            || observation.is_optional() != entry.optional
            || observation.is_condition_evidence_transition() != entry.condition
        {
            return Err(OutboxFailure::Capacity);
        }
        let retained_frame = if entry.retained {
            line.clear();
            reader
                .read_until(b'\n', &mut line)
                .map_err(|_| OutboxFailure::Capacity)?;
            let envelope = serde_json::from_slice(&line).map_err(|_| OutboxFailure::Capacity)?;
            let mut encoded = String::new();
            reader
                .take(entry.encoded_bytes as u64 + 1)
                .read_to_string(&mut encoded)
                .map_err(|_| OutboxFailure::Capacity)?;
            if encoded.len() != entry.encoded_bytes {
                return Err(OutboxFailure::Capacity);
            }
            Some(RetainedObservationFrame {
                envelope,
                encoded: encoded.into(),
            })
        } else {
            None
        };
        Ok(PendingAssignmentObservation {
            id,
            observation,
            retained_frame,
        })
    }

    fn remove_entry_file(&self, id: u64) {
        if let Err(error) = fs::remove_file(self.entry_path(id))
            && error.kind() != std::io::ErrorKind::NotFound
            && let Some(recorder) = &self.recorder
        {
            recorder.record(
                "runner.observation_outbox",
                [KeyValue::new(
                    crate::telemetry::attribute::ERROR_TYPE,
                    "remove_entry",
                )],
            );
        }
    }

    #[cfg(test)]
    pub(in crate::service) fn block_writes(&self) {
        fs::rename(&self.directory, self.directory.with_extension("blocked")).unwrap();
        fs::write(&self.directory, b"unavailable queue directory").unwrap();
    }

    #[cfg(test)]
    pub(super) fn unblock_writes(&self) {
        fs::remove_file(&self.directory).unwrap();
        fs::rename(self.directory.with_extension("blocked"), &self.directory).unwrap();
    }
}

impl ObservationOutboxState {
    fn allocate_id(&mut self) -> Result<u64, OutboxFailure> {
        let id = self.next_id;
        self.next_id = id.checked_add(1).ok_or(OutboxFailure::Sequence)?;
        Ok(id)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::service) enum OutboxFailure {
    Capacity,
    Encoding,
    Sequence,
}
// Envelope fields have fixed-width public IDs; only the sequence and timestamp
// grow. Size the complete frame with the longest sequence the protocol encoder
// accepts and the longest UTC timestamp the transport can format.
fn maximum_runner_envelope() -> RunnerEnvelope {
    RunnerEnvelope {
        message_id: "rmsg_01k0z6r1w8f4jy2m7q9v3x5abc".to_owned(),
        runner_id: "rnr_01k0z6r1w8f4jy2m7q9v3x5abd".to_owned(),
        boot_id: "rbt_01k0z6r1w8f4jy2m7q9v3x5abe".to_owned(),
        sequence: i64::MAX as u64,
        sent_at: "9999-12-31T23:59:59.999999999Z".to_owned(),
    }
}

fn encoded_observation_bytes(
    observation: &AssignmentObservation,
    envelope: RunnerEnvelope,
) -> Result<usize, OutboxFailure> {
    encode_runner_frame(&observation.runner_frame(envelope))
        .map(|frame| frame.len())
        .map_err(|_| OutboxFailure::Encoding)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn preparing() -> AssignmentObservation {
        AssignmentObservation::Preparing {
            effect_id: "eff_01k0z6r1w8f4jy2m7q9v3x5abc".to_owned(),
            assignment_id: "asn_01k0z6r1w8f4jy2m7q9v3x5abc".to_owned(),
            offered_execution_spec_id: "xsp_01k0z6r1w8f4jy2m7q9v3x5abc".to_owned(),
        }
    }

    #[test]
    fn outbox_keeps_two_thousand_mandatory_reports_in_order() {
        let outbox = ObservationOutbox::new();
        let ids: Vec<_> = (0..2_000)
            .map(|_| outbox.enqueue(preparing()).unwrap())
            .collect();
        let pending = outbox.pending(&BTreeSet::new(), 2_000);
        assert_eq!(
            pending
                .into_iter()
                .map(|entry| entry.id)
                .collect::<Vec<_>>(),
            ids
        );
    }

    #[test]
    fn outbox_replays_the_exact_retained_frame() {
        let outbox = ObservationOutbox::new();
        let id = outbox
            .enqueue_execution(
                "asn_01k0z6r1w8f4jy2m7q9v3x5abc",
                "atm_01k0z6r1w8f4jy2m7q9v3x5abc",
                ExecutionReport::Started,
            )
            .unwrap();
        let observation = outbox
            .pending(&BTreeSet::new(), 1)
            .pop()
            .unwrap()
            .observation;
        let envelope = maximum_runner_envelope();
        let encoded: Arc<str> = String::from_utf8(
            encode_runner_frame(&observation.runner_frame(envelope.clone())).unwrap(),
        )
        .unwrap()
        .into();
        let frame: Value = serde_json::from_str(&encoded).unwrap();
        assert_eq!(frame["sentAt"], envelope.sent_at);
        assert_eq!(
            frame["payload"]["occurredAt"],
            outbox
                .sleeper
                .utc_now()
                .format(&time::format_description::well_known::Rfc3339)
                .unwrap(),
        );
        assert!(outbox.claim_for_transport(id));
        outbox.mark_encoded(id);
        outbox
            .retain_frame(
                id,
                &observation,
                &RetainedObservationFrame {
                    envelope: envelope.clone(),
                    encoded: encoded.clone(),
                },
            )
            .unwrap();
        assert!(outbox.pending(&BTreeSet::new(), 1).is_empty());
        assert!(outbox.finish_transport().is_empty());
        let replay = outbox.pending(&BTreeSet::new(), 1).pop().unwrap();
        assert_eq!(replay.id, id);
        assert_eq!(replay.observation, observation);
        assert_eq!(
            replay.retained_frame.unwrap(),
            RetainedObservationFrame { envelope, encoded }
        );
        let file = fs::OpenOptions::new()
            .write(true)
            .open(outbox.entry_path(id))
            .unwrap();
        file.set_len(file.metadata().unwrap().len() - 1).unwrap();
        assert_eq!(
            outbox.read_pending(&BTreeSet::new(), 1),
            Err(OutboxFailure::Capacity)
        );
        assert!(outbox.contains(id));
    }

    #[test]
    fn outbox_removes_files_on_acknowledgement_and_fencing() {
        let outbox = ObservationOutbox::new();
        let observation = preparing();
        let acknowledged = outbox.enqueue(observation.clone()).unwrap();
        let fenced = outbox.enqueue(observation.clone()).unwrap();
        let in_flight = outbox.enqueue(observation.clone()).unwrap();
        assert!(outbox.claim_for_transport(in_flight));
        for id in [acknowledged, fenced, in_flight] {
            assert!(outbox.contains(id));
            assert!(outbox.entry_path(id).is_file());
        }

        assert!(outbox.acknowledge(acknowledged).is_some());
        assert!(!outbox.entry_path(acknowledged).exists());
        assert_eq!(
            outbox.fence_assignment(observation.assignment_id()),
            [fenced, in_flight]
        );
        assert!(!outbox.entry_path(fenced).exists());
        assert!(!outbox.entry_path(in_flight).exists());
        assert!(!outbox.contains(fenced));
        assert!(outbox.contains(in_flight));
        assert!(outbox.pending(&BTreeSet::new(), 3).is_empty());
        assert_eq!(outbox.finish_transport(), BTreeSet::from([in_flight]));
        assert!(!outbox.contains(in_flight));
    }

    #[test]
    fn withdrawn_authority_fences_artifact_requests_and_preserves_report_delivery() {
        let outbox = ObservationOutbox::new();
        let assignment = preparing();
        let assignment_id = assignment.assignment_id();
        let artifact_request = |assignment_id: &str| AssignmentObservation::Artifact {
            delivery_id: 1,
            request: ArtifactRequest::RegisterResult {
                assignment_id: assignment_id.to_owned(),
                attempt_id: "atm_01k0z6r1w8f4jy2m7q9v3x5abc".to_owned(),
                size_bytes: 2,
                sha256: "ab".repeat(32),
            },
        };
        let sent = outbox.enqueue(artifact_request(assignment_id)).unwrap();
        assert!(outbox.claim_for_transport(sent));
        outbox.mark_encoded(sent);
        let unsent = outbox.enqueue(artifact_request(assignment_id)).unwrap();
        let other = outbox
            .enqueue(artifact_request("asn_01k0z6r1w8f4jy2m7q9v3x5abd"))
            .unwrap();
        let report = outbox
            .enqueue_execution(
                assignment_id,
                "atm_01k0z6r1w8f4jy2m7q9v3x5abc",
                ExecutionReport::AssignmentInterrupted {
                    reason: "graceful_shutdown".to_owned(),
                },
            )
            .unwrap();

        outbox.fence_artifact_requests(assignment_id);

        assert!(!outbox.contains(unsent));
        assert!(outbox.acknowledge(sent).is_some());
        assert_eq!(
            outbox
                .pending(&BTreeSet::new(), 4)
                .into_iter()
                .map(|entry| entry.id)
                .collect::<Vec<_>>(),
            [other, report]
        );
    }

    #[test]
    fn outbox_leaves_the_report_queued_when_frame_retention_fails() {
        let outbox = ObservationOutbox::new();
        let observation = preparing();
        let envelope = maximum_runner_envelope();
        let encoded = encode_runner_frame(&observation.runner_frame(envelope.clone())).unwrap();
        let frame = RetainedObservationFrame {
            envelope,
            encoded: String::from_utf8(encoded).unwrap().into(),
        };
        let id = outbox.enqueue(observation.clone()).unwrap();
        assert!(outbox.claim_for_transport(id));
        outbox.block_writes();

        assert_eq!(
            outbox.retain_frame(id, &observation, &frame),
            Err(OutboxFailure::Capacity)
        );
        assert!(outbox.contains(id));
        assert!(outbox.finish_transport().is_empty());
        assert_eq!(
            outbox.read_pending(&BTreeSet::new(), 1),
            Err(OutboxFailure::Capacity)
        );
        outbox.unblock_writes();

        let pending = outbox.pending(&BTreeSet::new(), 1).pop().unwrap();
        assert_eq!(pending.id, id);
        assert_eq!(pending.observation, observation);
        assert!(pending.retained_frame.is_none());
    }

    #[tokio::test]
    async fn continuation_ready_waits_for_durable_ack_not_frame_encoding() {
        let outbox = ObservationOutbox::new();
        let id = outbox
            .enqueue(AssignmentObservation::ContinuationReady {
                assignment_id: "asn_01k0z6r1w8f4jy2m7q9v3x5abc".to_owned(),
                attempt_id: "atm_01k0z6r1w8f4jy2m7q9v3x5abc".to_owned(),
                start_snapshot: serde_json::json!({
                    "algorithm": "git_worktree_sha256_v1", "unavailable": "git_unavailable"
                }),
                quiescence: serde_json::json!({
                    "groupsRecorded": 0, "groupsTerminated": 0, "groupsAbsent": 0,
                    "provenAt": "2026-09-01T00:00:00Z"
                }),
                modified: serde_json::json!("unknown"),
            })
            .unwrap();
        let sleeper = crate::service::test_support::fixture_sleeper();
        let expiry = (sleeper.utc_now() + time::Duration::minutes(1))
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap();
        let deadline =
            PreparationDeadline::from_wire(&expiry, sleeper.utc_now(), sleeper.now()).unwrap();
        outbox.mark_encoded(id);
        let cancellation = CaptureCancellation::default();
        let wait =
            outbox.wait_for_continuation_ready(id, deadline, &cancellation, sleeper.as_ref());
        tokio::pin!(wait);
        assert!(
            std::future::poll_fn(|context| {
                std::task::Poll::Ready(
                    std::future::Future::poll(wait.as_mut(), context).is_pending(),
                )
            })
            .await
        );
        assert!(outbox.acknowledge(id).is_some());
        assert!(
            crate::service::test_support::with_watchdog(wait)
                .await
                .unwrap()
                .is_ok()
        );
    }

    #[test]
    fn outbox_accounts_for_the_maximum_envelope_without_a_padding_guess() {
        let observation = AssignmentObservation::Preparing {
            effect_id: "eff_01k0z6r1w8f4jy2m7q9v3x5abc".to_owned(),
            assignment_id: "asn_01k0z6r1w8f4jy2m7q9v3x5abc".to_owned(),
            offered_execution_spec_id: "xsp_01k0z6r1w8f4jy2m7q9v3x5abc".to_owned(),
        };
        let maximum = maximum_runner_envelope();
        let mut compact = maximum.clone();
        compact.sequence = 1;
        compact.sent_at = "2026-07-23T00:00:00Z".to_owned();
        let overhead = encoded_observation_bytes(&observation, maximum.clone()).unwrap()
            - encoded_observation_bytes(&observation, compact).unwrap();
        assert_eq!(
            overhead,
            maximum.sequence.to_string().len() - 1 + maximum.sent_at.len()
                - "2026-07-23T00:00:00Z".len()
        );
        let outbox = ObservationOutbox::new();
        let id = outbox.enqueue(observation.clone()).unwrap();
        assert_eq!(
            outbox.lock().entries[&id].encoded_bytes,
            encoded_observation_bytes(&observation, maximum).unwrap()
        );
    }
}
