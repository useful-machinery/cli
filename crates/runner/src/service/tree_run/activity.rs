//! Whether a held tree run is working and what its latest report shows.
//!
//! A run starts working. Its `RunActivity` follows reports of a changed run, and reads
//! working when the loop continues on an answer or ends. If the command leaves the run
//! waiting, the loop restores waiting when it returns to the wait. An evaluation of a
//! polled wait leaves the activity waiting unless it reports a change. The activity also
//! counts the run's `useful` commands in flight for step lease cleanup. The
//! assignment manager reads it to take an offer while every run it holds waits
//! and to fence the reports of an ended run when it never reported a wait.
//!
//! Beside that it keeps the loop's last read of the run directory, which the assignment
//! manager's overview copies, and where the run's directory and its log are, which the
//! manager's read of one assignment copies; nothing decides by either.

use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use crate::agent_login::step::StepResolver;
use crate::control_protocol::{OverviewRunningStep, OverviewWait, StepPathPart};

/// One held run's activity, shared by its tree run and the assignment manager.
pub(in crate::service) struct RunActivity {
    state: Mutex<ActivityState>,
}

#[derive(Default)]
struct ActivityState {
    /// Whether the loop reads the run as waiting.
    waiting: bool,
    /// Whether any report of the loop carried a wait; never cleared.
    reported_wait: bool,
    /// The run's `useful` commands started and not yet reaped or dropped.
    in_flight: usize,
    step_credentials: Option<Arc<StepResolver>>,
    /// The loop's last read of the run directory; `None` until its first.
    read: Option<RunRead>,
    /// Where the run's directory and its log are; each `None` until published.
    paths: RunPaths,
}

/// Where a held tree run's files are, as the manager's read of one assignment gives them:
/// the run directory once the loop has located it, which for an adopted run is under the
/// earlier attempt's home, and the assignment's own `tree-run.log`.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(in crate::service) struct RunPaths {
    pub(in crate::service) directory: Option<PathBuf>,
    pub(in crate::service) log: Option<PathBuf>,
}

/// The resume loop's read of a run directory, as an overview publishes it: the record's
/// position and subject, the wait the read held, and the steps running now.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(in crate::service) struct RunRead {
    pub(in crate::service) position: Vec<StepPathPart>,
    pub(in crate::service) subject: Option<String>,
    pub(in crate::service) wait: Option<OverviewWait>,
    /// At most 16, in the order the step reader scans them.
    pub(in crate::service) running_steps: Vec<OverviewRunningStep>,
    /// The steps running now left out past the 16 listed.
    pub(in crate::service) running_steps_omitted: u64,
}

impl RunActivity {
    /// A run's activity before its loop reports anything: working.
    pub(in crate::service) fn new() -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(ActivityState::default()),
        })
    }

    fn state(&self) -> MutexGuard<'_, ActivityState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Records the loop's last report: waiting exactly when it carried a wait.
    pub(in crate::service) fn reported(&self, waiting: bool) {
        let mut state = self.state();
        state.waiting = waiting;
        state.reported_wait |= waiting;
    }

    /// Updates the activity while leaving the history of queued reports intact.
    pub(super) fn set_waiting(&self, waiting: bool) {
        self.state().waiting = waiting;
    }

    /// Keeps `read` as the loop's last read of the run directory, which decides nothing; the
    /// lock is held for the exchange alone and the earlier read dropped after it.
    pub(in crate::service) fn record_read(&self, read: RunRead) {
        let earlier = self.state().read.replace(read);
        drop(earlier);
    }

    /// The loop's last read of the run directory; `None` before its first.
    pub(in crate::service) fn last_read(&self) -> Option<RunRead> {
        self.state().read.clone()
    }

    /// Keeps `log` as where the run's log is, set once where the log is made.
    pub(in crate::service) fn publish_log(&self, log: PathBuf) {
        self.state().paths.log = Some(log);
    }

    /// Keeps `directory` as where the run's directory is, as the loop has located it; the
    /// earlier path is dropped after the lock.
    pub(in crate::service) fn publish_directory(&self, directory: Option<PathBuf>) {
        let earlier = std::mem::replace(&mut self.state().paths.directory, directory);
        drop(earlier);
    }

    /// Where the run's directory and its log are, each `None` until published; the lock is
    /// held for the copy alone.
    pub(in crate::service) fn paths(&self) -> RunPaths {
        self.state().paths.clone()
    }

    /// Sets the run working when the answer is dropped, as the loop's end does.
    pub(in crate::service) fn working_at_end(&self) -> WorkingAtEnd<'_> {
        WorkingAtEnd(self)
    }

    /// Whether the loop reads the run as waiting.
    pub(in crate::service) fn is_waiting(&self) -> bool {
        self.state().waiting
    }

    /// Whether the loop ever reported a wait, which Cloud may have answered by offering the
    /// runner another run before the end of this one is settled.
    pub(in crate::service) fn has_reported_wait(&self) -> bool {
        self.state().reported_wait
    }

    /// Attach the assignment's resolver before any of the run's commands use it.
    pub(in crate::service) fn track_step_credentials(&self, resolver: Arc<StepResolver>) {
        let mut state = self.state();
        resolver.track_commands();
        state.step_credentials = Some(resolver);
    }

    /// Counts a command of the run in flight until the answer is dropped.
    pub(in crate::service) fn start_command(self: &Arc<Self>) -> CommandInFlight {
        let mut state = self.state();
        if state.in_flight == 0
            && let Some(resolver) = &state.step_credentials
        {
            resolver.start_commands();
        }
        state.in_flight += 1;
        drop(state);
        CommandInFlight(Arc::clone(self))
    }
}

/// The end of a run's loop, which leaves the run working when dropped, its last read
/// holding no wait and no step running, since the run has no process once the loop ends.
pub(in crate::service) struct WorkingAtEnd<'a>(&'a RunActivity);

impl Drop for WorkingAtEnd<'_> {
    fn drop(&mut self) {
        self.0.set_waiting(false);
        if let Some(read) = &mut self.0.state().read {
            read.wait = None;
            read.running_steps.clear();
            read.running_steps_omitted = 0;
        }
    }
}

/// A command of a run in flight, counted until it is dropped.
pub(in crate::service) struct CommandInFlight(Arc<RunActivity>);

impl Drop for CommandInFlight {
    fn drop(&mut self) {
        let mut state = self.0.state();
        state.in_flight = state.in_flight.saturating_sub(1);
        if state.in_flight == 0
            && let Some(resolver) = &state.step_credentials
        {
            resolver.end_commands();
        }
    }
}

/// What the assignment manager holds, for the kept-run schedule.
pub(in crate::service) enum HeldRuns {
    /// No assignment in any state.
    Nothing,
    /// Only tree runs whose activities read waiting when they were collected,
    /// each of which must still read waiting for the pass to act.
    Waiting(Vec<Arc<RunActivity>>),
    /// An assignment that is not a waiting tree run.
    Working,
}

impl HeldRuns {
    /// Whether all held runs read waiting, including after collecting them.
    pub(in crate::service) fn none_working(&self) -> bool {
        match self {
            Self::Nothing => true,
            Self::Waiting(activities) => activities.iter().all(|activity| activity.is_waiting()),
            Self::Working => false,
        }
    }
}
