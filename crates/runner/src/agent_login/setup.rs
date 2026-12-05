//! One agent-login setup pass of the serving runner: ask Cloud which agent logins the runner is authorized
//! for, install what is new, remove what has ended, and record each
//! provider's readiness. A pass defers delivery, installation and removal
//! of a login while a step holds it. A pass that changes a provider's
//! readiness, or cannot record it, writes one
//! `runner.agent_login_setup` record. Each admission makes
//! a pass of its own when due, then asks Cloud for the assignment's grant
//! tokens outside host mode. Each refresh while it runs replaces or removes those files
//! under the same lock as a pass; the admission then reports
//! the sources it settled to Cloud, a report Cloud does not take writing one
//! `runner.credential_sources` record. How
//! the provider answered each use of an offered login is noted in memory while the
//! assignment runs and folded into the readiness by the next pass. Every pass removes the grant token files no assignment
//! the runner holds owns, which an ended assignment, an interrupted runner or
//! an earlier release left, and a pass made while the runner
//! holds no assignment marks ended each OAuth entry left without an end; the
//! end of an assignment marks its admission's entries ended, unless a later
//! admission has recorded its own, and a refresh records an entry only while
//! its admission is the last that recorded them. A setup the
//! control socket asks for, or one the schedule makes that installs a login,
//! then checks unheld logins with their providers outside the pass. A second pass records
//! the checks' answers. A periodic or `sync` pass uses the mode the runner holds when it
//! begins. In `host` it asks Cloud only to
//! report removals and records each removed coding agent login as `foreign_login`.

use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use opentelemetry::KeyValue;
use time::OffsetDateTime;
use useful_execution::{ClaudeCodeCloudProvider, HarnessLoginOutcome};

use super::check::{CHECK_ALLOWANCE, LoginCheck, LoginCheckOutcome};
use super::cloud::{
    AgentLoginCloud, AssignmentSignInAnswer, CloudFailure, CredentialPicksFailure,
    CredentialPicksRequest, Delivery, DeliveryFailure, DeliveryRefusal, DeliveryRequest,
    HostDeclaration, HostDeclarationCheck, HostDeclarationReport, HttpAgentLoginCloud,
    InstalledLogin, LoginStatus, ProviderLogin, ProviderReport, StatusRequest,
    TokenFailureReportFailure, TokenFailureRequest,
};
use super::codex;
use super::directory::{self, LoginDirectory};
use super::grant_token::{self, AssignmentGrantTokens, TokenFiles};
use super::hold::{LoginHold, LoginHoldState, LoginHolds};
use super::mode::CredentialModeCell;
use super::readiness::{
    self, HostDeclarationReadiness, Installation, LastUse, LoginReadiness, ReadinessDocument,
    ReadinessError, RecordedLogin, UseOutcome,
};
use super::sign_in::{ExchangeFailure, SignInProgram, SignInSelection, SignIns};
use super::{
    FailureCause, FailureStage, OperatingSystem, ServiceEnvironment, StepFailure, credential_source,
};
use crate::control_protocol::{
    AgentLoginProvider, AgentLoginState, CredentialMode, DeclarationState, SignInReadiness,
    UnansweredCheck,
};
use crate::enrollment::remove_leftover_temporary_files;
use crate::runner_http;
use crate::runner_http::ServingTarget;
use crate::service::Sleeper;
use crate::telemetry::{self, Outcome, Recorder, attribute};

/// The record a pass writes when it changes a provider's readiness or fails.
pub(crate) const SETUP_EVENT: &str = "runner.agent_login_setup";

/// The record of a credential pick report Cloud did not
/// take.
pub(crate) const CREDENTIAL_SOURCES_EVENT: &str = "runner.credential_sources";

/// An API key outcome report Cloud could not record.
const TOKEN_FAILURE_REPORT_EVENT: &str = "runner.credential_token_failure";

/// The longest one pass's requests take: at most a status request, a declaration
/// report, a sign-in exchange, one delivery per installable provider and a closing status request, each
/// bounded by the request timeout. A pass whose closing answer ends a login
/// it installed reports once more, a request this bound does not count.
const PASS_BOUND: Duration = Duration::from_secs(
    runner_http::REQUEST_TIMEOUT.as_secs() * (4 + AgentLoginProvider::INSTALLABLE.len() as u64),
);
const SIGN_IN_POLL_INTERVAL: Duration = Duration::from_secs(1);
const SIGN_IN_EXCHANGE_EVENT: &str = "runner.sign_in_exchange";

/// How long `sync_credentials` waits for its setup: a pass already
/// running, the setup's pass, a check per installable provider and declaration, and the
/// second pass that records what they found.
pub(crate) const SYNC_BOUND: Duration = Duration::from_secs(
    PASS_BOUND.as_secs() * 3
        + CHECK_ALLOWANCE.as_secs()
            * (AgentLoginProvider::INSTALLABLE.len() + ClaudeCodeCloudProvider::ALL.len()) as u64,
);

/// Where a pass failed apart from any one provider's setup, as its record's
/// `error.type`.
#[derive(Clone, Copy, Debug)]
enum PassStage {
    /// Reading the readiness document.
    Load,
    /// Replacing it.
    Write,
    /// Starting the pass's thread.
    Spawn,
    /// Removing a legacy Claude Code token.
    Cleanup,
}

impl PassStage {
    const fn error_type(self) -> &'static str {
        match self {
            Self::Load => "agent_login_readiness_load_failed",
            Self::Write => "agent_login_readiness_write_failed",
            Self::Spawn => "agent_login_setup_spawn_failed",
            Self::Cleanup => "agent_login_legacy_cleanup_failed",
        }
    }
}

/// Whether the setup has ended and how many of the threads it started still
/// run.
#[derive(Default)]
struct ThreadCount {
    ended: bool,
    running: usize,
}

/// The setup's threads, counted under one lock that the end also takes, so
/// no thread starts after the end and the wait for none sees every thread
/// that did.
struct SetupThreads(tokio::sync::watch::Sender<ThreadCount>);

impl SetupThreads {
    fn new() -> Self {
        Self(tokio::sync::watch::Sender::new(ThreadCount::default()))
    }

    fn ended(&self) -> bool {
        self.0.borrow().ended
    }

    /// Counts a thread about to start, answering what uncounts it when
    /// dropped; `None`, counting nothing, once the setup has ended.
    fn start(self: &Arc<Self>) -> Option<SetupThread> {
        self.0
            .send_if_modified(|count| {
                if count.ended {
                    return false;
                }
                count.running += 1;
                true
            })
            .then(|| SetupThread(Arc::clone(self)))
    }

    fn end(&self) {
        self.0.send_modify(|count| count.ended = true);
    }

    /// Resolves once no thread the setup started still runs.
    async fn none_running(&self) {
        // The sender is `self`, so the wait cannot see it closed.
        let _ = self
            .0
            .subscribe()
            .wait_for(|count| count.running == 0)
            .await;
    }
}

/// One counted setup thread, uncounted when dropped: when the thread has run,
/// or with its unstarted closure when it could not start.
struct SetupThread(Arc<SetupThreads>);

impl Drop for SetupThread {
    fn drop(&mut self) {
        self.0
            .0
            .send_modify(|count| count.running = count.running.saturating_sub(1));
    }
}

/// Stops new work after setup ends.
struct EndableGate {
    threads: Arc<SetupThreads>,
}

impl EndableGate {
    fn none_working(&self) -> bool {
        !self.threads.ended()
    }
}

/// Who asked for a setup, which decides the logins it
/// checks.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SetupCaller {
    /// `useful runner sync`, through the control socket: every login the
    /// pass leaves `ready` is checked.
    Sync,
    /// The schedule, at start and every interval: a login the pass
    /// installed is checked.
    Schedule,
}

/// What a setup did: its outcome, each login whose check gave no answer,
/// and the credential mode its pass read where it began, none where the
/// setup made no pass.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct SetupAnswer {
    pub(crate) outcome: SetupOutcome,
    pub(crate) unanswered: Vec<UnansweredCheck>,
    pub(crate) mode: Option<CredentialMode>,
}

/// What a pass did.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum SetupOutcome {
    /// A held login needed a change. The document includes what the pass
    /// settled for other logins. An ended setup answers without a document.
    Busy(Option<ReadinessDocument>),
    /// The pass ran to the end; the readiness it recorded.
    Recorded(ReadinessDocument),
    /// The readiness document could be neither read nor removed, or could
    /// not be replaced, or the pass could not start.
    Failed,
}

/// Everything a pass needs besides the clock.
pub(crate) struct SetupDependencies {
    cloud: Arc<dyn AgentLoginCloud>,
    check: Arc<dyn LoginCheck>,
    environment: ServiceEnvironment,
    readiness_path: PathBuf,
    directory: LoginDirectory,
    sign_ins: Option<SignIns>,
    os: OperatingSystem,
    recorder: Arc<Recorder>,
    /// The credential mode the runner goes by, which a periodic or `sync`
    /// setup reads once where it begins.
    credential_mode: Arc<CredentialModeCell>,
}

impl SetupDependencies {
    /// Uses the serving target for Cloud requests, `check` for logins, and
    /// the process's own environment. The readiness document and agent-login
    /// directory live beside the protected state at `runner_state_path`.
    pub(crate) fn enrolled(
        target: ServingTarget,
        check: Arc<dyn LoginCheck>,
        runner_state_path: &Path,
        recorder: Arc<Recorder>,
    ) -> Self {
        Self::new(
            Arc::new(HttpAgentLoginCloud::new(target)),
            check,
            ServiceEnvironment::from_variables(std::env::vars_os()),
            runner_state_path,
            recorder,
        )
    }

    /// Setup that asks `cloud`, checks logins with `check`, stands back
    /// for the host's logins in host mode, and keeps its readiness
    /// document and agent-login directory beside the protected state at
    /// `runner_state_path`.
    pub(crate) fn new(
        cloud: Arc<dyn AgentLoginCloud>,
        check: Arc<dyn LoginCheck>,
        environment: ServiceEnvironment,
        runner_state_path: &Path,
        recorder: Arc<Recorder>,
    ) -> Self {
        Self {
            cloud,
            check,
            environment,
            readiness_path: readiness::readiness_path(runner_state_path),
            directory: LoginDirectory::beside(runner_state_path),
            sign_ins: None,
            os: OperatingSystem::current(),
            recorder,
            credential_mode: Arc::default(),
        }
    }

    pub(crate) fn with_sign_ins(mut self, program: Option<SignInProgram>) -> io::Result<Self> {
        self.sign_ins = Some(SignIns::open(
            tokio::runtime::Handle::current(),
            &self.directory,
            program,
            Arc::clone(&self.recorder),
        )?);
        Ok(self)
    }

    pub(crate) fn sign_in_view_root(&self) -> Option<useful_execution::StepViewRoot> {
        self.sign_ins.as_ref().map(SignIns::step_view_root)
    }

    /// The same setup, going by the mode `cell` holds rather than by a cell
    /// of its own that learns nothing, which reads as none.
    pub(crate) fn with_credential_mode(mut self, cell: Arc<CredentialModeCell>) -> Self {
        self.credential_mode = cell;
        self
    }
}

/// The setup's clock.
type Clock = Arc<dyn Fn() -> OffsetDateTime + Send + Sync>;

/// Agent-login setup bound to one serving process. Passes never overlap: a
/// pass asked for while another runs waits for it and then runs. It counts
/// the threads its setups run on and can be ended, after which it starts
/// none and a running one stops at its next step.
pub(crate) struct AgentLoginSetup {
    dependencies: SetupDependencies,
    /// The gate of the periodic and `sync` passes, which holds the setup's
    /// threads.
    gate: EndableGate,
    clock: Clock,
    /// Held through every pass, admission, refresh and marking of an
    /// assignment's end, so none interleaves with another's writes.
    pass: Mutex<PassHold>,
    /// The uses noted since a pass last folded them in.
    uses: NotedUses,
    pub(super) holds: LoginHolds,
    /// The latest answered check per cloud provider, tied to the declaration that was checked.
    declaration_checks: Mutex<Vec<(HostDeclaration, LastUse)>>,
    sign_in_failure: Mutex<Option<ExchangeFailure>>,
    /// The grant token files of each assignment the runner holds.
    grant_files: Arc<TokenFiles>,
}

/// What the setup's `pass` lock holds.
#[derive(Debug, Default)]
struct PassHold {
    /// The assignment whose admission last recorded the OAuth entries, the
    /// only one whose end marks them and whose refresh records them.
    recording: Option<String>,
    /// Whether a `host` pass removed an install the record named and Cloud
    /// has answered no status request since, so the next `host` pass reports
    /// the removal again. Kept in memory alone: a restart
    /// forgets it.
    removal_unreported: bool,
}

/// What the setup an admission makes for itself did: the agent-login pass,
/// when it made one, the readiness the grant-token requests recorded, when
/// the document could be read and written, and what it holds of the
/// assignment's grant tokens.
#[derive(Debug)]
pub(crate) struct AdmissionSetup {
    pub(crate) agent_logins: Option<SetupOutcome>,
    pub(crate) grants: Option<ReadinessDocument>,
    pub(crate) tokens: AssignmentGrantTokens,
}

impl AgentLoginSetup {
    pub(super) fn now(&self) -> OffsetDateTime {
        (self.clock)()
    }

    pub(super) fn noted_uses(&self) -> Vec<NotedUse> {
        self.uses.noted()
    }

    pub(crate) fn new(
        dependencies: SetupDependencies,
        clock: impl Fn() -> OffsetDateTime + Send + Sync + 'static,
    ) -> Self {
        let grant_files = Arc::new(TokenFiles::new(
            dependencies.directory.clone(),
            Arc::clone(&dependencies.recorder),
        ));
        Self {
            dependencies,
            gate: EndableGate {
                threads: Arc::new(SetupThreads::new()),
            },
            clock: Arc::new(clock),
            pass: Mutex::new(PassHold::default()),
            uses: NotedUses::default(),
            holds: LoginHolds::default(),
            declaration_checks: Mutex::default(),
            sign_in_failure: Mutex::default(),
            grant_files,
        }
    }

    /// Ends a lease of this assignment and keeps the harness's answer for the next pass.
    pub(super) fn release_login(
        &self,
        assignment_id: &str,
        lease_id: &str,
        outcome: Option<HarnessLoginOutcome>,
    ) {
        let last_use = outcome.map(|outcome| noted_last_use(outcome, (self.clock)()));
        if self
            .holds
            .release_sign_in(assignment_id, lease_id, last_use)
        {
            return;
        }
        let mut holds = self.holds.lock();
        let std::collections::btree_map::Entry::Occupied(entry) =
            holds.entries.entry(lease_id.to_owned())
        else {
            return;
        };
        if entry.get().assignment_id != assignment_id {
            return;
        }
        let hold = entry.remove();
        if let Some(last_use) = last_use {
            self.uses.note(NotedUse {
                provider: hold.provider,
                agent_login_id: hold.agent_login_id,
                generation: hold.generation,
                last_use,
            });
        }
        self.holds.released(&holds, hold.provider);
    }

    pub(super) fn assignment_sign_in(
        &self,
        boot_id: &str,
        assignment_id: &str,
    ) -> Result<AssignmentSignInAnswer, CloudFailure> {
        self.dependencies
            .cloud
            .assignment_sign_in(boot_id, assignment_id)
    }

    pub(super) fn assignment_has_member(
        &self,
        boot_id: &str,
        assignment_id: &str,
    ) -> Result<bool, CloudFailure> {
        self.dependencies
            .cloud
            .assignment_has_member(boot_id, assignment_id)
    }

    pub(super) fn hold_sign_in(
        &self,
        lease_id: &str,
        hold: LoginHold,
        retrying: bool,
    ) -> Option<SignInSelection> {
        self.dependencies.sign_ins.as_ref()?.hold(
            &self.holds,
            lease_id,
            hold,
            retrying,
            (self.clock)(),
        )
    }

    #[cfg(test)]
    pub(crate) fn install_sign_in_for_test(&self, id: &str, generation: u64) -> PathBuf {
        self.dependencies
            .sign_ins
            .as_ref()
            .unwrap()
            .install_for_test(id, generation)
    }

    pub(crate) async fn next_pass_requested(&self) {
        self.holds.next_pass_requested().await;
    }

    pub(crate) fn request_pass(&self) {
        self.holds.request_pass();
    }

    /// While a login process is open, send its progress and pick up the
    /// member's sealed code without repeating the rest of agent-login setup.
    pub(crate) async fn drive_sign_ins(self: Arc<Self>, sleeper: Arc<dyn Sleeper>) {
        let Some(sign_ins) = &self.dependencies.sign_ins else {
            return;
        };
        let mut polling = sign_ins.polling();
        while polling.wait_for(|active| *active).await.is_ok() {
            sleeper.sleep(SIGN_IN_POLL_INTERVAL).await;
            let Some(thread) = self.gate.threads.start() else {
                return;
            };
            let setup = Arc::clone(&self);
            if tokio::task::spawn_blocking(move || {
                if !setup.gate.threads.ended() {
                    setup.exchange_sign_ins(setup.dependencies.credential_mode.mode(), None);
                }
                drop(setup);
                drop(thread);
            })
            .await
            .is_err()
            {
                return;
            }
        }
    }

    fn exchange_sign_ins(
        &self,
        mode: Option<CredentialMode>,
        previous: Option<&[SignInReadiness]>,
    ) -> (Vec<SignInReadiness>, bool) {
        let Some(sign_ins) = &self.dependencies.sign_ins else {
            return (Vec::new(), false);
        };
        let exchange = sign_ins.exchange(
            self.dependencies.cloud.as_ref(),
            mode,
            previous,
            &self.holds,
        );
        if previous.is_none() && exchange.changed {
            self.request_pass();
        }
        self.record_sign_in_failure(exchange.result.err());
        (exchange.held, exchange.busy)
    }

    fn record_sign_in_failure(&self, failure: Option<ExchangeFailure>) {
        // The fast poll can see the same outage every second. Keep the first
        // occurrence and any change in the cause.
        let mut previous = self
            .sign_in_failure
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if std::mem::replace(&mut *previous, failure) == failure {
            return;
        }
        let Some(failure) = failure else {
            return;
        };
        let cause = match failure {
            ExchangeFailure::Cloud(failure) => failure.cause(),
            ExchangeFailure::Directory(kind) => FailureCause::Io(kind),
        };
        let mut attributes = vec![
            KeyValue::new(attribute::ERROR_TYPE, "runner_sign_in_exchange_failed"),
            KeyValue::new(attribute::FAILURE_CAUSE_TYPE, cause.as_str()),
        ];
        if let FailureCause::HttpStatus(status) = cause {
            attributes.push(KeyValue::new(
                "http.response.status_code",
                i64::from(status),
            ));
        }
        self.dependencies
            .recorder
            .start(SIGN_IN_EXCHANGE_EVENT, attributes)
            .finish(Outcome::Failure);
    }

    #[cfg(test)]
    pub(crate) fn hold_login_for_test(&self, provider: AgentLoginProvider, generation: u64) {
        self.holds.lock().entries.insert(
            "step".into(),
            super::hold::LoginHold {
                assignment_id: "assignment".into(),
                command_epoch: 1,
                provider,
                agent_login_id: crate::service::FAKE_AGENT_LOGIN_ID.into(),
                generation,
            },
        );
    }

    /// Ends the setup: a later `set_up` answers `Busy` without a thread,
    /// and a setup still running makes no further Cloud request, install,
    /// removal or login check.
    pub(crate) fn close(&self) {
        self.gate.threads.end();
        self.holds.close();
    }

    /// Resolves once no thread a setup started still runs, each counted as
    /// gone only after it has dropped its reference to the setup.
    pub(crate) async fn threads_exited(&self) {
        self.gate.threads.none_running().await;
    }

    /// Runs one setup for `caller` on a thread of its own, since its
    /// requests, file writes and checks block, and answers what it did:
    /// `Busy` when a held login needed a change or the setup has ended.
    pub(crate) async fn set_up(self: &Arc<Self>, caller: SetupCaller) -> SetupAnswer {
        self.set_up_on(caller, |setup| {
            std::thread::Builder::new()
                .name("useful-agent-login-setup".to_owned())
                .spawn(setup)
                .map(|_detached| ())
        })
        .await
    }

    /// A setup the schedule makes, as its outcome.
    #[cfg(test)]
    pub(crate) async fn run_pass(self: &Arc<Self>) -> SetupOutcome {
        self.set_up(SetupCaller::Schedule).await.outcome
    }

    /// `set_up`, with `spawn` starting the setup on a thread of its own.
    async fn set_up_on(
        self: &Arc<Self>,
        caller: SetupCaller,
        spawn: impl FnOnce(Box<dyn FnOnce() + Send>) -> io::Result<()>,
    ) -> SetupAnswer {
        let Some(thread) = self.gate.threads.start() else {
            return SetupAnswer {
                outcome: SetupOutcome::Busy(None),
                unanswered: Vec::new(),
                mode: None,
            };
        };
        let setup = Arc::clone(self);
        let (sender, receiver) = tokio::sync::oneshot::channel();
        // The thread is uncounted only after it has let the setup go, and
        // also when it cannot start, which drops the closure unrun.
        let started = spawn(Box::new(move || {
            let _ = sender.send(setup.set_up_blocking(caller));
            drop(setup);
            drop(thread);
        }));
        let failed = || SetupAnswer {
            outcome: SetupOutcome::Failed,
            unanswered: Vec::new(),
            mode: None,
        };
        if let Err(error) = started {
            self.record_failure(PassStage::Spawn, error.kind());
            return failed();
        }
        receiver.await.unwrap_or_else(|_| failed())
    }

    /// One setup for `caller`: a pass; then, only when it recorded the
    /// readiness and with the `pass` lock released, a check of each login
    /// the caller's rule names, skipping held logins, so no admission waits for a check;
    /// then, when a check found an answer, a second pass that records it as
    /// the login's last use and reports it.
    /// A check writes nothing itself. Each pass goes by the credential mode
    /// the runner goes by when it takes the `pass` lock, read once there
    /// and never at a request; each check goes
    /// by the mode the first pass went by.
    fn set_up_blocking(&self, caller: SetupCaller) -> SetupAnswer {
        let (outcome, earlier, record, mode) = {
            let mut pass = self.pass.lock().unwrap_or_else(PoisonError::into_inner);
            let mode = self.dependencies.credential_mode.mode();
            // What the document held before the pass, against which the
            // schedule's rule finds what the pass installed.
            let earlier = ReadinessDocument::load(&self.dependencies.readiness_path)
                .ok()
                .flatten();
            let (outcome, record) = self.pass_recording(&mut pass.removal_unreported, mode);
            (outcome, earlier, record, mode)
        };
        let (first, mut record) = match (&outcome, record) {
            (SetupOutcome::Recorded(first) | SetupOutcome::Busy(Some(first)), Some(record)) => {
                (first, record)
            }
            (_, record) => {
                self.record_changes(record.as_ref());
                return SetupAnswer {
                    outcome,
                    unanswered: Vec::new(),
                    mode,
                };
            }
        };
        let (noted, unanswered) = self.check_logins(caller, earlier.as_ref(), first, mode);
        let noted = self.check_declarations(caller, earlier.as_ref(), first) || noted;
        // A check that gave no answer is named in the pass's record whether
        // or not the provider's readiness changed, unless the provider's
        // setup already failed a step, which the record names first.
        record.failures.extend(unanswered.iter().map(|check| {
            (
                check.provider,
                StepFailure {
                    stage: FailureStage::Check,
                    cause: FailureCause::Check(check.cause),
                },
            )
        }));
        self.record_changes(Some(&record));
        let outcome = if noted {
            match self.run_pass_blocking() {
                // Setup ended before the second pass could record the checks.
                SetupOutcome::Busy(None) => outcome,
                second => second,
            }
        } else {
            outcome
        };
        SetupAnswer {
            outcome,
            unanswered,
            mode,
        }
    }

    /// Checks each login that `caller`'s rule names in `document`, the
    /// readiness the setup's pass recorded over `earlier`: every `ready`
    /// install for a sync, and a `ready` install `earlier` did not hold for
    /// the schedule. Each check skips a login held by a step. An answer
    /// is noted as the login's last use, as a
    /// step's release notes one. Answers whether it
    /// noted one, and each login whose check gave no answer. Each check goes
    /// by `mode`, the credential mode the setup's pass went by.
    fn check_logins(
        &self,
        caller: SetupCaller,
        earlier: Option<&ReadinessDocument>,
        document: &ReadinessDocument,
        mode: Option<CredentialMode>,
    ) -> (bool, Vec<UnansweredCheck>) {
        let mut noted = false;
        let mut unanswered = Vec::new();
        for login in &document.logins {
            let Some(installation) = login.installation() else {
                continue;
            };
            let named = login.state == AgentLoginState::Ready
                && match caller {
                    SetupCaller::Sync => true,
                    SetupCaller::Schedule => {
                        earlier
                            .and_then(|earlier| earlier.login(login.provider))
                            .and_then(LoginReadiness::installation)
                            != Some(installation)
                    }
                };
            if !named {
                continue;
            }
            if !self.gate.none_working() {
                break;
            }
            if self.holds.held(login.provider) {
                continue;
            }
            match self
                .dependencies
                .check
                .check(login.provider, installation, mode)
            {
                LoginCheckOutcome::Answered(outcome) => {
                    self.uses.note(NotedUse {
                        provider: login.provider,
                        agent_login_id: installation.agent_login_id.clone(),
                        generation: installation.generation,
                        last_use: noted_last_use(outcome, (self.clock)()),
                    });
                    noted = true;
                }
                LoginCheckOutcome::NoAnswer(cause) => unanswered.push(UnansweredCheck {
                    provider: login.provider,
                    cause,
                }),
            }
        }
        (noted, unanswered)
    }

    fn run_pass_blocking(&self) -> SetupOutcome {
        let mut pass = self.pass.lock().unwrap_or_else(PoisonError::into_inner);
        let mode = self.dependencies.credential_mode.mode();
        self.pass_under(&mut pass.removal_unreported, mode)
    }

    fn check_declarations(
        &self,
        caller: SetupCaller,
        earlier: Option<&ReadinessDocument>,
        document: &ReadinessDocument,
    ) -> bool {
        let mut noted = false;
        for declaration in &document.declarations {
            if declaration.state != DeclarationState::Found
                || (caller == SetupCaller::Schedule
                    && earlier.is_some_and(|earlier| {
                        earlier.declarations.iter().any(|entry| {
                            entry.id == declaration.id
                                && entry.cloud_provider == declaration.cloud_provider
                                && entry.state == DeclarationState::Found
                        })
                    }))
            {
                continue;
            }
            if !self.gate.none_working() {
                break;
            }
            // A declaration records only whether the provider accepted or refused it.
            if let LoginCheckOutcome::Answered(
                outcome @ (HarnessLoginOutcome::Accepted | HarnessLoginOutcome::Refused),
            ) = self
                .dependencies
                .check
                .check_declaration(declaration.cloud_provider)
            {
                let last_use = noted_last_use(outcome, (self.clock)());
                let mut checks = self
                    .declaration_checks
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                checks.retain(|(entry, _)| entry.cloud_provider != declaration.cloud_provider);
                checks.push((
                    HostDeclaration {
                        id: declaration.id.clone(),
                        cloud_provider: declaration.cloud_provider,
                    },
                    last_use,
                ));
                noted = true;
            }
        }
        noted
    }

    fn refresh_declarations(
        &self,
        previous: &[HostDeclarationReadiness],
    ) -> Vec<HostDeclarationReadiness> {
        let selected = &self.dependencies.environment.selected_cloud_providers;
        let noted = self
            .declaration_checks
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let last_use = |id: &str, provider| {
            let recorded = previous
                .iter()
                .find(|entry| entry.id == id && entry.cloud_provider == provider)
                .and_then(|entry| entry.last_use);
            noted
                .iter()
                .find(|(entry, _)| entry.id == id && entry.cloud_provider == provider)
                .map(|(_, last_use)| *last_use)
                .filter(|noted| recorded.is_none_or(|recorded| noted.at >= recorded.at))
                .or(recorded)
        };
        let report = HostDeclarationReport {
            selected: selected.clone(),
            checks: previous
                .iter()
                .filter_map(|entry| {
                    last_use(&entry.id, entry.cloud_provider).map(|last_use| HostDeclarationCheck {
                        cloud_provider: entry.cloud_provider,
                        outcome: last_use.outcome,
                        checked_at: last_use.at,
                    })
                })
                .collect(),
        };
        let declarations = self
            .dependencies
            .cloud
            .host_declarations(&report)
            .unwrap_or_else(|_| {
                previous
                    .iter()
                    .map(|entry| HostDeclaration {
                        id: entry.id.clone(),
                        cloud_provider: entry.cloud_provider,
                    })
                    .collect()
            });
        declarations
            .into_iter()
            .map(|entry| HostDeclarationReadiness {
                last_use: last_use(&entry.id, entry.cloud_provider),
                id: entry.id,
                cloud_provider: entry.cloud_provider,
                state: if selected.contains(&entry.cloud_provider) {
                    DeclarationState::Found
                } else {
                    DeclarationState::NotFound
                },
            })
            .collect()
    }

    /// Sets up the native logins an assignment may need, on the admission's
    /// blocking worker. Each held login defers its change independently.
    /// With no mode it makes a pass only if readiness names an installed or
    /// authorized login. In host mode the pass removes runner logins and asks
    /// Cloud only to report a removal. In Cloud mode it asks for native logins.
    /// The same pass lock protects the grant token requests that follow,
    /// which use the mode from the offer and are skipped in host mode.
    pub(crate) fn set_up_admission(
        self: &Arc<Self>,
        mode: Option<CredentialMode>,
        boot_id: &str,
        run_id: &str,
        assignment_id: &str,
    ) -> AdmissionSetup {
        let mut pass = self.pass.lock().unwrap_or_else(PoisonError::into_inner);
        let agent_logins = self.admission_pass(&mut pass.removal_unreported, mode);
        // A pass refreshes the declarations itself; otherwise the grant document does.
        let refresh_declarations = agent_logins.is_none();
        let (grants, tokens) = self.admit_grant_tokens(
            &mut pass.recording,
            mode,
            boot_id,
            run_id,
            assignment_id,
            refresh_declarations,
        );
        AdmissionSetup {
            agent_logins,
            grants,
            tokens,
        }
    }

    /// Asks Cloud for the assignment's grant tokens for each listed provider
    /// outside host mode, and records each
    /// provider's entry for the run in the readiness document, with each coding agent's source as it stands at this
    /// admission under `mode`; the caller holds the pass lock, whose `recording` it
    /// sets to the assignment, so the end of an earlier one no longer marks
    /// the entries. A document that cannot be read is
    /// neither replaced nor written, its failure recorded as a pass's is,
    /// and the tokens are kept all the same.
    fn admit_grant_tokens(
        self: &Arc<Self>,
        recording: &mut Option<String>,
        mode: Option<CredentialMode>,
        boot_id: &str,
        run_id: &str,
        assignment_id: &str,
        refresh_declarations: bool,
    ) -> (Option<ReadinessDocument>, AssignmentGrantTokens) {
        *recording = Some(assignment_id.to_owned());
        let now = (self.clock)();
        let (previous, mut document) = self.grant_document(now);
        if refresh_declarations {
            document.declarations = self.refresh_declarations(&document.declarations);
        }
        let tokens = self.asking(boot_id, run_id, assignment_id, now).admit(
            Arc::downgrade(self),
            mode,
            &self.dependencies.environment,
            previous.as_ref().ok().and_then(Option::as_ref),
            &mut document,
        );
        // An admission that made no pass still offers and reports each
        // coding agent's source as it now stands under the assignment's
        // mode, so the document records the same.
        self.record_sources(&mut document, mode);
        let recorded = previous.is_ok() && self.write(&document);
        (recorded.then_some(document), tokens)
    }

    /// Asks Cloud again for the token of the provider `step` names, for the
    /// assignment `assignment_id` of the run `run_id` and the boot `boot_id` whose
    /// token files the runner holds, keeps or removes its file and records its
    /// entry, which only the runner's three have, while that assignment's
    /// admission is the last that recorded the entries, under the pass lock, so
    /// that a refresh never interleaves with a pass's or an admission's writes to
    /// the directory or the readiness document. Answers what the refresh task does
    /// next, the state, issuer and generation it recorded for the task to carry
    /// on, and the readiness it recorded when it changed the entry and could read
    /// and write the document; a provider with no entry changes none, so nothing
    /// is written or published for it.
    pub(crate) fn refresh_grant_token(
        &self,
        boot_id: &str,
        run_id: &str,
        assignment_id: &str,
        step: &grant_token::RefreshStep,
    ) -> (
        grant_token::Next,
        grant_token::Recorded,
        Option<ReadinessDocument>,
    ) {
        let pass = self.pass.lock().unwrap_or_else(PoisonError::into_inner);
        let now = (self.clock)();
        let asking = self.asking(boot_id, run_id, assignment_id, now);
        // The entries are another admission's: the refresh keeps its file
        // and records none.
        if pass.recording.as_deref() != Some(assignment_id) {
            let (next, recorded, _) = asking.refresh(step, None);
            return (next, recorded, None);
        }
        let (previous, mut document) = self.grant_document(now);
        let (next, recorded, changed) = asking.refresh(
            step,
            Some((
                previous.as_ref().ok().and_then(Option::as_ref),
                &mut document,
            )),
        );
        let written = changed && previous.is_ok() && self.write(&document);
        (next, recorded, written.then_some(document))
    }

    /// Marks ended, at the setup's time, each OAuth entry without an end,
    /// now that the assignment `assignment_id` has ended, under the pass
    /// lock: only while that assignment's admission is the last that
    /// recorded the entries, so the end of an earlier one never marks a
    /// later one's. Answers the document it wrote, for publishing; `None`
    /// when it marked nothing, when the document cannot be read, which
    /// leaves it as it is, or cannot be written. It changes no state, so it
    /// writes no `runner.grant_token` record; a failed load or write is
    /// recorded as a pass's is.
    pub(crate) fn mark_grants_ended(&self, assignment_id: &str) -> Option<ReadinessDocument> {
        let pass = self.pass.lock().unwrap_or_else(PoisonError::into_inner);
        if pass.recording.as_deref() != Some(assignment_id) {
            return None;
        }
        let now = (self.clock)();
        let (previous, mut document) = self.grant_document(now);
        let marked = matches!(previous, Ok(Some(_))) && document.end_grants(now);
        (marked && self.write(&document)).then_some(document)
    }

    /// Sends the assignment's credential picks from a blocking worker. A
    /// failure writes one `runner.credential_sources` event with only the
    /// assignment and the closed cause. A Cloud without the route is silent.
    pub(crate) fn report_credential_picks(&self, request: &CredentialPicksRequest) {
        let Err(CredentialPicksFailure::Cloud(failure)) =
            self.dependencies.cloud.credential_picks(request)
        else {
            return;
        };
        let cause = failure.cause();
        let mut attributes = vec![
            KeyValue::new(attribute::ASSIGNMENT_ID, request.assignment_id.clone()),
            KeyValue::new(attribute::CREDENTIAL_SOURCES_FAILURE_CAUSE, cause.as_str()),
        ];
        if let FailureCause::HttpStatus(status) = cause {
            attributes.push(KeyValue::new(
                attribute::CREDENTIAL_SOURCES_HTTP_STATUS,
                i64::from(status),
            ));
        }
        self.dependencies
            .recorder
            .start(CREDENTIAL_SOURCES_EVENT, attributes)
            .finish(Outcome::Failure);
    }

    /// Returns whether Cloud recorded the report. A missing route and a
    /// refusal of this assignment or key version are settled responses.
    pub(super) fn report_token_failure(&self, request: &TokenFailureRequest) -> bool {
        match self.dependencies.cloud.token_failure(request) {
            Ok(()) => true,
            Err(TokenFailureReportFailure::NoRoute | TokenFailureReportFailure::Refused(_)) => {
                false
            }
            Err(TokenFailureReportFailure::Cloud(failure)) => {
                self.dependencies
                    .recorder
                    .start(
                        TOKEN_FAILURE_REPORT_EVENT,
                        [
                            KeyValue::new(attribute::ASSIGNMENT_ID, request.assignment_id.clone()),
                            KeyValue::new(attribute::ERROR_TYPE, failure.cause().as_str()),
                        ],
                    )
                    .finish(Outcome::Failure);
                false
            }
        }
    }

    pub(super) fn step_token_asking<'a>(
        &'a self,
        boot_id: &'a str,
        run_id: &'a str,
        assignment_id: &'a str,
    ) -> grant_token::Asking<'a> {
        self.asking(boot_id, run_id, assignment_id, (self.clock)())
    }

    /// What a grant-token request of the assignment `assignment_id` of the
    /// run `run_id` and the boot `boot_id`, made at `now`, asks Cloud with
    /// and keeps its tokens in.
    fn asking<'a>(
        &'a self,
        boot_id: &'a str,
        run_id: &'a str,
        assignment_id: &'a str,
        now: OffsetDateTime,
    ) -> grant_token::Asking<'a> {
        grant_token::Asking {
            cloud: self.dependencies.cloud.as_ref(),
            files: &self.grant_files,
            boot_id,
            run_id,
            assignment_id,
            now,
        }
    }

    /// The readiness document as recorded, its failure to load recorded as
    /// a pass's is, and the document a grant-token request at `now` records
    /// into: the recorded one, or an empty one when there is none or it
    /// cannot be read.
    fn grant_document(
        &self,
        now: OffsetDateTime,
    ) -> (
        Result<Option<ReadinessDocument>, ReadinessError>,
        ReadinessDocument,
    ) {
        let previous = ReadinessDocument::load(&self.dependencies.readiness_path)
            .inspect_err(|error| self.record_failure(PassStage::Load, error.kind()));
        let mut document = match &previous {
            Ok(Some(previous)) => previous.clone(),
            Ok(None) | Err(_) => ReadinessDocument {
                updated_at: now,
                logins: Vec::new(),
                unknown: Vec::new(),
                declarations: Vec::new(),
                sign_ins: Vec::new(),
            },
        };
        document.updated_at = now;
        (previous, document)
    }

    /// The admission's agent-login pass under the pass lock
    /// its caller holds, whose `removal_unreported` it is given, going by
    /// the assignment's credential mode `mode`. In `host` it is the `host`
    /// pass whatever the record names, local unless it removed a recorded
    /// install or a report is owed; in `cloud` it is made
    /// whatever the record names, so that what the assignment is offered is
    /// Cloud's answer rather than the runner's memory; with
    /// none it is made only where the record names a login as installed or
    /// as authorized without being ready.
    fn admission_pass(
        &self,
        removal_unreported: &mut bool,
        mode: Option<CredentialMode>,
    ) -> Option<SetupOutcome> {
        let named = match mode {
            Some(CredentialMode::Host | CredentialMode::Cloud) => true,
            None => ReadinessDocument::load(&self.dependencies.readiness_path)
                .ok()
                .flatten()
                .is_some_and(|document| {
                    AgentLoginProvider::INSTALLABLE
                        .into_iter()
                        .filter_map(|provider| document.login(provider))
                        .any(authorized_or_installed)
                }),
        };
        named.then(|| self.pass_under(removal_unreported, mode))
    }

    /// One pass going by `mode`, each install and removal under the holds lock,
    /// writing its record; the caller holds the `pass` lock, whose
    /// `removal_unreported` it is given.
    fn pass_under(
        &self,
        removal_unreported: &mut bool,
        mode: Option<CredentialMode>,
    ) -> SetupOutcome {
        let (outcome, record) = self.pass_recording(removal_unreported, mode);
        self.record_changes(record.as_ref());
        outcome
    }

    /// `pass_under`, answering what its record names rather than writing it:
    /// none for a pass that failed, or for an ended setup. In `host` it is the `host` pass, which asks Cloud
    /// nothing but the report of a removal;
    /// `cloud` and no mode make the same pass and give Cloud's logins
    /// precedence. Any status request Cloud answers
    /// leaves no removal unreported.
    fn pass_recording(
        &self,
        removal_unreported: &mut bool,
        mode: Option<CredentialMode>,
    ) -> (SetupOutcome, Option<PassRecord>) {
        if !self.gate.none_working() {
            return (SetupOutcome::Busy(None), None);
        }
        let _deferred = self.holds.deferred_pass();
        // What no assignment the runner holds owns is no assignment's.
        // Every writer of these files holds the `pass` lock, which the
        // caller holds, so no write is in flight and none needs the
        // assignment manager's lock.
        self.remove_leftover_temporary_files();
        if let Err(error) = self
            .dependencies
            .directory
            .remove_legacy_claude_code_token()
        {
            self.record_failure(PassStage::Cleanup, error.kind());
            return (SetupOutcome::Failed, None);
        }
        self.grant_files.remove_leftovers();
        let now = (self.clock)();
        let path = &self.dependencies.readiness_path;
        let previous = match ReadinessDocument::load(path) {
            Ok(previous) => previous,
            // A record that is not the runner's document vouches for nothing.
            // The runner's directory is its own, so the pass goes on as if
            // nothing were recorded, replacing or removing what is there,
            // once the record is gone: one this pass cannot remove fails
            // every pass. A record an I/O failure kept the pass from reading
            // may still be the only record of an install, so it stays and
            // the pass fails.
            Err(error) => {
                self.record_failure(PassStage::Load, error.kind());
                if !error.replaceable() || directory::remove_file(path).is_err() {
                    return (SetupOutcome::Failed, None);
                }
                None
            }
        };
        let previous = previous.as_ref();
        let (sign_ins, sign_ins_busy) = self.exchange_sign_ins(
            mode,
            Some(previous.map_or(&[], |document| document.sign_ins.as_slice())),
        );
        let recorded =
            |provider: AgentLoginProvider| previous.and_then(|document| document.login(provider));
        // The uses noted so far, which this pass folds into the entry of
        // the install each was noted for.
        let noted = self.uses.noted();
        let with_last_use = |mut login: LoginReadiness| {
            login.last_use = last_use(&login, recorded(login.provider), &noted);
            login
        };
        // The entries the pass carries unread: while the runner holds no
        // assignment, each OAuth entry left without an end is one no
        // assignment holds, so it is marked ended now; while it holds one,
        // none is. An admission's own pass made while no other is held
        // marks the earlier assignment's, which the admission then
        // replaces.
        let holds_none = !self.grant_files.holds_any();
        let carried = previous.map_or_else(Vec::new, |document| {
            let mut carried = document.clone();
            if holds_none {
                carried.end_grants(now);
            }
            carried.unknown
        });
        let cloud = self.dependencies.cloud.as_ref();
        let declarations = match mode {
            Some(CredentialMode::Host) => Vec::new(),
            None | Some(CredentialMode::Cloud) => self.refresh_declarations(
                previous.map_or(&[], |document| document.declarations.as_slice()),
            ),
        };
        // The providers settled so far, in order, then what was last
        // recorded for the rest, each with its source as the directory
        // stands when the document is written.
        let document = |settled: &[LoginReadiness]| {
            let mut document = ReadinessDocument {
                updated_at: now,
                logins: settled
                    .iter()
                    .cloned()
                    .chain(
                        AgentLoginProvider::INSTALLABLE
                            .into_iter()
                            .filter(|provider| {
                                settled.iter().all(|login| login.provider != *provider)
                            })
                            .filter_map(|provider| recorded(provider).cloned().map(with_last_use)),
                    )
                    .collect(),
                unknown: carried.clone(),
                declarations: declarations.clone(),
                sign_ins: sign_ins.clone(),
            };
            self.record_sources(&mut document, mode);
            document
        };
        match mode {
            Some(CredentialMode::Host) => {
                return self.host_pass(removal_unreported, previous, &document, now);
            }
            None | Some(CredentialMode::Cloud) => {}
        }
        let answer = cloud.status(&self.status_request(previous));
        if answer.is_ok() {
            *removal_unreported = false;
        }
        let mut settled = Vec::with_capacity(AgentLoginProvider::INSTALLABLE.len());
        let mut failures = Vec::new();
        let mut busy = sign_ins_busy;
        for provider in AgentLoginProvider::INSTALLABLE {
            let entry = recorded(provider);
            // Unable to ask, the runner keeps what it last knew of a provider
            // Cloud did not authorize and the runner holds nothing of, or
            // that it has never recorded.
            if answer.is_err() && !entry.is_some_and(authorized_or_installed) {
                settled.extend(entry.cloned());
                continue;
            }
            let mut installed = entry.and_then(LoginReadiness::installation);
            let named = answer
                .as_ref()
                .ok()
                .and_then(|answer| answer.iter().find(|login| login.provider == provider));
            // What the pass recorded for the provider on the way, if anything.
            let mut ended = None;
            let outcome = match &answer {
                Err(failure) => Some(Settled::failed(
                    AgentLoginState::CloudUnavailable,
                    entry.and_then(|entry| entry.login.clone()),
                    StepFailure {
                        stage: FailureStage::Status,
                        cause: failure.cause(),
                    },
                )),
                Ok(_) => {
                    match installed.filter(|installation| self.superseded(installation, named)) {
                        None => self.settle(provider, installed, named, now),
                        // Cloud names another agent login, or this build
                        // keeps the provider's login elsewhere: the install
                        // the record names ends, and is recorded as ended,
                        // before anything else is asked for.
                        Some(installation) => match self.end(
                            provider,
                            Some(installation),
                            AgentLoginState::NotAuthorized,
                            Some(RecordedLogin::Named(installation.agent_login_id.clone())),
                        ) {
                            Some(Settled {
                                state,
                                login,
                                failure: None,
                                change,
                            }) => {
                                let entry = LoginReadiness {
                                    provider,
                                    state,
                                    checked_at: Some(now),
                                    login,
                                    last_use: None,
                                    source: None,
                                };
                                let mut recorded = settled.clone();
                                recorded.push(entry.clone());
                                if !self.write_provider(provider, &document(&recorded), change) {
                                    return (SetupOutcome::Failed, None);
                                }
                                installed = None;
                                ended = Some(entry);
                                self.settle(provider, None, named, now)
                            }
                            failed => failed,
                        },
                    }
                }
            };
            let Some(Settled {
                state,
                login,
                failure,
                change,
            }) = outcome
            else {
                settled.extend(ended);
                busy = true;
                continue;
            };
            let login = with_last_use(LoginReadiness {
                provider,
                state,
                checked_at: Some(now),
                login,
                last_use: None,
                source: None,
            });
            let changed = login.installation() != installed;
            settled.push(login);
            failures.extend(failure.map(|failure| (provider, failure)));
            // An install or removal is recorded before the pass goes on, so
            // the record vouches for the file whatever stops the pass next.
            if (changed || change.is_some())
                && !self.write_provider(provider, &document(&settled), change)
            {
                return (SetupOutcome::Failed, None);
            }
        }
        let mut document = document(&settled);
        if !self.write(&document) {
            return (SetupOutcome::Failed, None);
        }
        // What was noted is recorded, or was noted for an install that is
        // no longer the one recorded.
        self.uses.forget(&noted);
        // The status request carried what the previous pass recorded, so a
        // pass that changed it tells Cloud in the same pass, rather than the
        // next; not once an assignment has started, nor when Cloud did not
        // answer, which leaves nothing new to report. A failure changes
        // nothing recorded: it is named only beside each changed provider's
        // state in the pass's record, unless the provider's setup already
        // failed a step, which `record_changes` names first.
        let report = self.status_request(Some(&document));
        if self.gate.none_working() && answer.is_ok() && report != self.status_request(previous) {
            match cloud.status(&report) {
                Err(failure) => failures.extend(status_failures(failure.cause())),
                // End logins the closing answer no longer authorizes.
                Ok(closing) => {
                    let Ok((ended, deferred)) = self.end_unauthorized(
                        previous,
                        &mut document,
                        &closing,
                        &mut failures,
                        mode,
                    ) else {
                        return (SetupOutcome::Failed, None);
                    };
                    busy |= deferred;
                    if ended
                        && self.gate.none_working()
                        && let Err(failure) = cloud.status(&self.status_request(Some(&document)))
                    {
                        failures.extend(status_failures(failure.cause()));
                    }
                }
            }
        }
        let record = PassRecord {
            previous: previous.cloned(),
            document: document.clone(),
            failures,
        };
        let outcome = if busy {
            SetupOutcome::Busy(Some(document))
        } else {
            SetupOutcome::Recorded(document)
        };
        (outcome, Some(record))
    }

    /// The pass while the runner goes by `host`, over the readiness
    /// `previous` recorded, writing each document through `document`, at
    /// `now`: it asks Cloud for no status and
    /// no delivery, ends each installable provider's login through `end`
    /// while unheld, removing what is at its location in the runner's
    /// directory whether or not the record names it, and records the
    /// provider `foreign_login` with no agent login, or `install_failed`
    /// with the install it could not remove; a removal is recorded before
    /// the pass goes on. Where the document no longer names
    /// an install `previous` named, the removal is owed to Cloud and
    /// the pass reports it in one status request built from
    /// the document it wrote, whose answer it acts on in no way. A report
    /// Cloud does not answer stays owed in `removal_unreported`, and the
    /// next `host` pass makes it again, whether or not it removed anything.
    fn host_pass(
        &self,
        removal_unreported: &mut bool,
        previous: Option<&ReadinessDocument>,
        document: &dyn Fn(&[LoginReadiness]) -> ReadinessDocument,
        now: OffsetDateTime,
    ) -> (SetupOutcome, Option<PassRecord>) {
        let installed =
            |provider| previous.and_then(|previous| previous.login(provider)?.installation());
        let mut settled = Vec::with_capacity(AgentLoginProvider::INSTALLABLE.len());
        let mut failures = Vec::new();
        let mut busy = false;
        for provider in AgentLoginProvider::INSTALLABLE {
            let installed = installed(provider);
            let Some(Settled {
                state,
                login,
                failure,
                change,
            }) = self.end(provider, installed, AgentLoginState::ForeignLogin, None)
            else {
                busy = true;
                continue;
            };
            let entry = LoginReadiness {
                provider,
                state,
                checked_at: Some(now),
                login,
                last_use: None,
                source: None,
            };
            let changed = entry.installation() != installed;
            settled.push(entry);
            failures.extend(failure.map(|failure| (provider, failure)));
            if (changed || change.is_some())
                && !self.write_provider(provider, &document(&settled), change)
            {
                return (SetupOutcome::Failed, None);
            }
        }
        let document = document(&settled);
        if !self.write(&document) {
            return (SetupOutcome::Failed, None);
        }
        // What was noted was noted for an install no longer recorded.
        self.uses.forget(&self.uses.noted());
        let removed = AgentLoginProvider::INSTALLABLE.into_iter().any(|provider| {
            installed(provider).is_some_and(|installation| {
                document
                    .login(provider)
                    .and_then(LoginReadiness::installation)
                    != Some(installation)
            })
        });
        *removal_unreported |= removed;
        if self.gate.none_working() && *removal_unreported {
            match self
                .dependencies
                .cloud
                .status(&self.status_request(Some(&document)))
            {
                Ok(_answer) => *removal_unreported = false,
                Err(failure) => failures.extend(status_failures(failure.cause())),
            }
        }
        let record = PassRecord {
            previous: previous.cloned(),
            document: document.clone(),
            failures,
        };
        let outcome = if busy {
            SetupOutcome::Busy(Some(document))
        } else {
            SetupOutcome::Recorded(document)
        };
        (outcome, Some(record))
    }

    /// Removes the temporary files a write of the pass's own left when its
    /// process was killed before the rename, which may hold login material:
    /// the readiness document's beside the state; the token files an
    /// earlier release wrote there, in the runner's
    /// directory; the Codex home's; and the token files' in each held
    /// assignment's directory and its `grant-tokens`, each while it is a real
    /// directory. Only the serving runner writes with these prefixes, and
    /// every writer holds the pass lock, so every such file is a leftover;
    /// enrollment's own temporary files beside the state are not touched.
    /// The directory of an assignment the runner does not hold is removed
    /// whole (`TokenFiles::remove_leftovers`).
    fn remove_leftover_temporary_files(&self) {
        let dependencies = &self.dependencies;
        if let Some(state_directory) = dependencies.readiness_path.parent() {
            remove_leftover_temporary_files(state_directory, &[readiness::TEMPORARY_PREFIX]);
        }
        let logins = &dependencies.directory;
        if !directory::real_directory(logins.path()) {
            return;
        }
        let [github, gitlab, linear] = directory::GRANT_TOKEN_TEMPORARY_PREFIXES;
        remove_leftover_temporary_files(
            logins.path(),
            &[
                directory::LEGACY_CLAUDE_CODE_TEMPORARY_PREFIX,
                github,
                gitlab,
                linear,
            ],
        );
        let codex_home = logins.codex_home();
        if directory::real_directory(&codex_home) {
            remove_leftover_temporary_files(&codex_home, &codex::TEMPORARY_PREFIXES);
        }
        if !directory::real_directory(&logins.assignments()) {
            return;
        }
        for assignment_id in self.grant_files.held_assignments() {
            let (Some(own), Some(configured)) = (
                logins.assignment(&assignment_id),
                logins.configured_grant_tokens(&assignment_id),
            ) else {
                continue;
            };
            if !directory::real_directory(&own) {
                continue;
            }
            remove_leftover_temporary_files(&own, &directory::GRANT_TOKEN_TEMPORARY_PREFIXES);
            if directory::real_directory(&configured) {
                remove_leftover_temporary_files(
                    &configured,
                    &[directory::CONFIGURED_GRANT_TOKEN_TEMPORARY_PREFIX],
                );
            }
        }
    }

    /// Ends each login this pass installed, as `document` records it against
    /// `previous`, that Cloud's closing answer `closing` no longer authorizes:
    /// Cloud answers `revoked` or `unauthorized`, names another agent login or
    /// no longer names the provider. It changes the provider's entry in
    /// `document` and asks for no delivery. Answers whether it ended or
    /// deferred any login. A failed readiness write fails the pass.
    fn end_unauthorized(
        &self,
        previous: Option<&ReadinessDocument>,
        document: &mut ReadinessDocument,
        closing: &[ProviderLogin],
        failures: &mut Vec<(AgentLoginProvider, StepFailure)>,
        mode: Option<CredentialMode>,
    ) -> Result<(bool, bool), ()> {
        let mut ended = false;
        let mut deferred = false;
        for index in 0..document.logins.len() {
            let entry = &mut document.logins[index];
            let provider = entry.provider;
            let Some(installation) = entry.installation().cloned() else {
                continue;
            };
            let earlier = previous
                .and_then(|previous| previous.login(provider))
                .and_then(LoginReadiness::installation);
            if earlier == Some(&installation) {
                continue;
            }
            let named = closing.iter().find(|login| login.provider == provider);
            let state = match named.map(|named| named.status) {
                None => AgentLoginState::NotAuthorized,
                Some(LoginStatus::Revoked) => AgentLoginState::Revoked,
                Some(LoginStatus::Unauthorized) => AgentLoginState::NotAuthorized,
                Some(_) if self.superseded(&installation, named) => AgentLoginState::NotAuthorized,
                Some(_) => continue,
            };
            let login = named.map(|named| RecordedLogin::Named(named.agent_login_id.clone()));
            let Some(Settled {
                state,
                login,
                failure,
                change,
            }) = self.end(provider, Some(&installation), state, login)
            else {
                deferred = true;
                continue;
            };
            entry.state = state;
            entry.login = login;
            entry.last_use = None;
            failures.extend(failure.map(|failure| (provider, failure)));
            self.record_sources(document, mode);
            if !self.write_provider(provider, document, change) {
                return Err(());
            }
            ended = true;
        }
        Ok((ended, deferred))
    }

    /// Records on each coding agent's entry in `document` its source, as
    /// `credential_source` settles it under `mode`, the credential mode of
    /// the pass or admission it serves, from the service's environment and
    /// what the runner's directory holds now, whatever Cloud answered: each pass and each admission writes it.
    /// In `cloud`, `credential_source` asks of a service environment that
    /// provides nothing, so no source is `host`.
    fn record_sources(&self, document: &mut ReadinessDocument, mode: Option<CredentialMode>) {
        let dependencies = &self.dependencies;
        for login in &mut document.logins {
            login.source = credential_source(
                login.provider,
                mode,
                &dependencies.environment,
                Some(&dependencies.directory),
                None,
            );
        }
    }

    /// Replaces the readiness document with `document`; on failure records
    /// why and answers false.
    fn write(&self, document: &ReadinessDocument) -> bool {
        match document.write(&self.dependencies.readiness_path) {
            Ok(()) => true,
            Err(error) => {
                self.record_failure(PassStage::Write, error.kind());
                false
            }
        }
    }

    /// Records a mutation before another step can read its file. A failed
    /// write leaves the provider unavailable to new steps until it is recorded.
    fn write_provider(
        &self,
        provider: AgentLoginProvider,
        document: &ReadinessDocument,
        change: Option<MutexGuard<'_, LoginHoldState>>,
    ) -> bool {
        let recorded = self.write(document);
        if let Some(mut held) = change {
            held.recorded(provider, recorded);
        }
        recorded
    }

    /// Whether the install the record names has ended now that Cloud names
    /// `named` for its provider: Cloud names another agent login, or this
    /// build keeps the provider's login at another location.
    fn superseded(&self, installation: &Installation, named: Option<&ProviderLogin>) -> bool {
        named.is_some_and(|named| {
            named.agent_login_id != installation.agent_login_id
                || self.location(named.provider).as_ref() != Some(&installation.installed_path)
        })
    }

    /// What the runner tells Cloud it can install, has installed and last
    /// recorded for each installable provider, with the last use of a
    /// `ready` install and when it was noted.
    fn status_request(&self, previous: Option<&ReadinessDocument>) -> StatusRequest {
        StatusRequest {
            os: self.dependencies.os,
            providers: AgentLoginProvider::INSTALLABLE
                .into_iter()
                .map(|provider| {
                    let entry = previous.and_then(|document| document.login(provider));
                    ProviderReport::new(
                        provider,
                        entry
                            .and_then(LoginReadiness::installation)
                            .map(|installation| InstalledLogin {
                                agent_login_id: installation.agent_login_id.clone(),
                                generation: installation.generation,
                            }),
                        entry.map(|entry| entry.state),
                        entry.and_then(|entry| entry.last_use),
                    )
                })
                .collect(),
        }
    }

    /// One provider's readiness from Cloud's answer about it, each install
    /// and removal under the holds lock, in a pass that goes by `cloud` or by no
    /// mode, where a login of the service's own never stands in the way;
    /// `None` when the gate refused a request, install or removal it
    /// needed.
    fn settle(
        &self,
        provider: AgentLoginProvider,
        installed: Option<&Installation>,
        answer: Option<&ProviderLogin>,
        now: OffsetDateTime,
    ) -> Option<Settled<'_>> {
        let Some(answer) = answer else {
            // Cloud no longer names the provider: nothing is authorized.
            return self.end(provider, installed, AgentLoginState::NotAuthorized, None);
        };
        let named = || RecordedLogin::Named(answer.agent_login_id.clone());
        let kept = || {
            installed
                .cloned()
                .map_or_else(named, RecordedLogin::Installed)
        };
        let generation = match answer.status {
            LoginStatus::Revoked => {
                return self.end(provider, installed, AgentLoginState::Revoked, Some(named()));
            }
            LoginStatus::Unauthorized => {
                return self.end(
                    provider,
                    installed,
                    AgentLoginState::NotAuthorized,
                    Some(named()),
                );
            }
            LoginStatus::UnsupportedTarget => {
                return Some(Settled::new(
                    AgentLoginState::UnsupportedTarget,
                    Some(kept()),
                ));
            }
            LoginStatus::Authorized {
                record_schema_version,
                ..
            } if !provider
                .record_schema_versions()
                .contains(&record_schema_version) =>
            {
                return Some(Settled::new(
                    AgentLoginState::UnsupportedTarget,
                    Some(kept()),
                ));
            }
            LoginStatus::Authorized { generation, .. } => generation,
        };
        // The install the record names is still held only while its file
        // is there and is what admission would offer: one deleted under the
        // runner (`codex logout` with the runner's Codex home), or a token
        // file admission reads no token from, is fetched and installed again.
        if let Some(installation) = installed
            && installation.agent_login_id == answer.agent_login_id
            && installation.generation == generation
            && self.location(provider).as_ref() == Some(&installation.installed_path)
            && directory::holds_file(&installation.installed_path)
        {
            return Some(Settled::new(AgentLoginState::Ready, Some(kept())));
        }
        // Cloud records a delivery. Ask only if this login can be installed,
        // and check again after the request before changing its files.
        drop(self.holds.change(provider)?);
        let request = DeliveryRequest {
            os: self.dependencies.os,
            provider,
            agent_login_id: answer.agent_login_id.clone(),
            generation,
        };
        match self.dependencies.cloud.delivery(&request) {
            Ok(delivery) => self.install(installed, &delivery, now, kept()),
            Err(DeliveryFailure::Refused(DeliveryRefusal::Revoked)) => {
                self.end(provider, installed, AgentLoginState::Revoked, Some(named()))
            }
            Err(DeliveryFailure::Refused(DeliveryRefusal::Unauthorized)) => self.end(
                provider,
                installed,
                AgentLoginState::NotAuthorized,
                Some(named()),
            ),
            Err(DeliveryFailure::Refused(DeliveryRefusal::StaleGeneration)) => {
                Some(Settled::new(AgentLoginState::StaleGeneration, Some(kept())))
            }
            Err(DeliveryFailure::Refused(DeliveryRefusal::UnsupportedTarget)) => Some(
                Settled::new(AgentLoginState::UnsupportedTarget, Some(kept())),
            ),
            Err(DeliveryFailure::Cloud(failure)) => Some(Settled::failed(
                AgentLoginState::CloudUnavailable,
                Some(kept()),
                StepFailure {
                    stage: FailureStage::Delivery,
                    cause: failure.cause(),
                },
            )),
        }
    }

    fn install(
        &self,
        installed: Option<&Installation>,
        delivery: &Delivery,
        now: OffsetDateTime,
        kept: RecordedLogin,
    ) -> Option<Settled<'_>> {
        if !delivery
            .provider
            .record_schema_versions()
            .contains(&delivery.record_schema_version)
        {
            return Some(Settled::new(AgentLoginState::UnsupportedTarget, Some(kept)));
        }
        let directory = &self.dependencies.directory;
        let change = self.holds.change(delivery.provider)?;
        let settled = match codex::install_codex(directory, installed, delivery, now) {
            Ok(installation) => Settled::new(
                AgentLoginState::Ready,
                Some(RecordedLogin::Installed(installation)),
            ),
            Err(refusal) => Settled {
                state: refusal.state(),
                login: Some(kept),
                failure: refusal.failure(),
                change: None,
            },
        };
        Some(Settled {
            change: Some(change),
            ..settled
        })
    }

    /// Ends the provider's login on this runner: removes what is at the
    /// provider's location in the runner's directory, recorded or not (an
    /// install the runner did not get to record is still its own, and left
    /// there it would be offered to every later assignment), and the
    /// recorded install's file when it is elsewhere in that directory, and
    /// records `state`. For Codex that location is the runner's whole Codex
    /// home, what Codex wrote there included; an install creates it again.
    /// A recorded install outside the directory, an older build's, is
    /// forgotten, never removed. What could not be removed is recorded as
    /// `install_failed`, so a later pass removes what is left. Each removal
    /// runs under the holds lock.
    fn end(
        &self,
        provider: AgentLoginProvider,
        installed: Option<&Installation>,
        state: AgentLoginState,
        login: Option<RecordedLogin>,
    ) -> Option<Settled<'_>> {
        let directory = &self.dependencies.directory;
        let home = (provider == AgentLoginProvider::Codex).then(|| directory.codex_home());
        let recorded = installed
            .map(|installation| installation.installed_path.clone())
            .filter(|path| directory.contains(path))
            // The home's removal takes a file recorded in it.
            .filter(|path| home.as_ref().is_none_or(|home| !path.starts_with(home)));
        let mut present: Vec<PathBuf> = recorded
            .into_iter()
            .chain(home.clone().or_else(|| self.location(provider)))
            // Nothing is at a path that does not exist or lies under
            // something that is not a directory.
            .filter(|path| {
                !path.symlink_metadata().is_err_and(|error| {
                    matches!(
                        error.kind(),
                        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                    )
                })
            })
            .collect();
        present.dedup();
        if present.is_empty() && installed.is_none() {
            return Some(Settled::new(state, login));
        }
        let change = self.holds.change(provider)?;
        let removed = present.iter().try_for_each(|path| {
            if home.as_ref() == Some(path) {
                // The login itself goes first, so a home whose removal
                // cannot finish holds no login to offer the next
                // assignment. Its own failure is not the answer: what
                // is left fails the home's removal, which reports it.
                let _ = directory.remove_tree(&codex::auth_path(directory));
            }
            directory.remove_tree(path)
        });
        let settled = match removed {
            Ok(()) => Settled::new(state, login),
            Err(error) => Settled::failed(
                AgentLoginState::InstallFailed,
                installed.cloned().map(RecordedLogin::Installed).or(login),
                StepFailure {
                    stage: FailureStage::Remove,
                    cause: FailureCause::Io(error.kind()),
                },
            ),
        };
        Some(Settled {
            change: Some(change),
            ..settled
        })
    }

    /// Where this build keeps the provider's login; `None` for a brokered
    /// provider, whose login it never keeps.
    fn location(&self, provider: AgentLoginProvider) -> Option<PathBuf> {
        let directory = &self.dependencies.directory;
        match provider {
            AgentLoginProvider::Codex => Some(codex::auth_path(directory)),
            AgentLoginProvider::ClaudeCode
            | AgentLoginProvider::Github
            | AgentLoginProvider::Gitlab
            | AgentLoginProvider::Linear => None,
        }
    }

    /// Writes one record naming each provider whose state, agent login or
    /// generation the pass of `record` changed, or whose check gave no
    /// answer, with its state and generation and the step that failed on
    /// the way, if one did; none when nothing changed and no check went
    /// unanswered, so an idle runner adds no record per interval.
    fn record_changes(&self, record: Option<&PassRecord>) {
        let Some(PassRecord {
            previous,
            document,
            failures,
            ..
        }) = record
        else {
            return;
        };
        let previous = previous.as_ref();
        let mut attributes = Vec::new();
        for login in &document.logins {
            let generation = login
                .installation()
                .map(|installation| installation.generation);
            let unchanged = previous
                .and_then(|previous| previous.login(login.provider))
                .is_some_and(|before| {
                    before.state == login.state
                        && agent_login_id(before) == agent_login_id(login)
                        && before
                            .installation()
                            .map(|installation| installation.generation)
                            == generation
                });
            let unanswered = failures.iter().any(|(provider, failure)| {
                *provider == login.provider && failure.stage == FailureStage::Check
            });
            if unchanged && !unanswered {
                continue;
            }
            let Some(keys) = ProviderKeys::of(login.provider) else {
                continue;
            };
            attributes.push(KeyValue::new(keys.state, login.state.as_str()));
            if let Some(generation) = generation {
                attributes.push(KeyValue::new(
                    keys.generation,
                    telemetry::integer(generation),
                ));
            }
            let failure = failures
                .iter()
                .find(|(provider, _)| *provider == login.provider);
            if let Some((_, failure)) = failure {
                attributes.push(KeyValue::new(keys.failure_stage, failure.stage.as_str()));
                attributes.push(KeyValue::new(keys.failure_cause, failure.cause.as_str()));
                if let FailureCause::HttpStatus(status) = failure.cause {
                    attributes.push(KeyValue::new(keys.http_status, i64::from(status)));
                }
            }
        }
        if !attributes.is_empty() {
            self.dependencies
                .recorder
                .start(SETUP_EVENT, attributes)
                .finish(Outcome::Success);
        }
    }

    /// Writes the record of a pass that failed at `stage` with an I/O
    /// failure of `kind`. A load failure of a document that is not the
    /// runner's is followed by the rest of the pass; a write failure after an
    /// install or removal leaves that change for the next pass to record.
    fn record_failure(&self, stage: PassStage, kind: io::ErrorKind) {
        self.dependencies
            .recorder
            .start(
                SETUP_EVENT,
                [
                    KeyValue::new(attribute::ERROR_TYPE, stage.error_type()),
                    KeyValue::new(
                        attribute::FAILURE_CAUSE_TYPE,
                        telemetry::io_error_class(kind),
                    ),
                ],
            )
            .finish(Outcome::Failure);
    }
}

/// Records what the harness reported about the login at the given time.
fn noted_last_use(outcome: HarnessLoginOutcome, at: OffsetDateTime) -> LastUse {
    let (outcome, resets_at) = match outcome {
        HarnessLoginOutcome::Accepted => (UseOutcome::Accepted, None),
        HarnessLoginOutcome::Refused => (UseOutcome::Refused, None),
        HarnessLoginOutcome::Exhausted { resets_at } => (UseOutcome::Exhausted, resets_at),
    };
    let resets_at = resets_at
        .and_then(|seconds| i64::try_from(seconds).ok())
        .and_then(|seconds| OffsetDateTime::from_unix_timestamp(seconds).ok());
    LastUse {
        outcome,
        at,
        resets_at,
    }
}

/// The last use `login` records: the one noted for its install, else the one
/// last recorded beside it, while that install is the one last recorded; an
/// install, or an ending, records none.
fn last_use(
    login: &LoginReadiness,
    previous: Option<&LoginReadiness>,
    noted: &[NotedUse],
) -> Option<LastUse> {
    let installation = login.installation()?;
    let previous = previous.filter(|previous| previous.installation() == Some(installation))?;
    latest_login_use(previous, noted)
}

/// The latest use at the installed generation, including a use not yet folded into readiness.
pub(super) fn latest_login_use(login: &LoginReadiness, noted: &[NotedUse]) -> Option<LastUse> {
    let installation = login.installation()?;
    noted
        .iter()
        .find(|noted| {
            noted.provider == login.provider
                && noted.agent_login_id == installation.agent_login_id
                && noted.generation == installation.generation
        })
        .map(|noted| noted.last_use)
        .or(login.last_use)
}

/// A use of an offered login, noted while its assignment ran.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct NotedUse {
    provider: AgentLoginProvider,
    agent_login_id: String,
    generation: u64,
    last_use: LastUse,
}

/// The uses noted since a pass last folded them in, at most one per
/// provider, the latest. A step release notes into it, and a pass takes
/// the lock only to read and to forget what it folded in. A process that stops before a pass
/// loses them.
#[derive(Debug, Default)]
struct NotedUses(Mutex<Vec<NotedUse>>);

impl NotedUses {
    fn note(&self, noted: NotedUse) {
        let mut uses = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        uses.retain(|kept| kept.provider != noted.provider);
        uses.push(noted);
    }

    fn noted(&self) -> Vec<NotedUse> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Forgets each of `folded`, keeping a use noted since.
    fn forget(&self, folded: &[NotedUse]) {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|kept| !folded.contains(kept));
    }
}

/// Whether the runner last knew the provider's login as installed, or as
/// authorized by Cloud without being ready, `foreign_login` included: the
/// entries a pass that cannot reach Cloud records as `cloud_unavailable`, so
/// that state only ever marks a provider Cloud did authorize, and those an
/// admission makes a pass for.
fn authorized_or_installed(entry: &LoginReadiness) -> bool {
    entry.installation().is_some() || entry.state.authorized_not_ready()
}

/// A status request's failure with `cause`, named beside each installable
/// provider's state in the pass's record.
fn status_failures(
    cause: FailureCause,
) -> [(AgentLoginProvider, StepFailure); AgentLoginProvider::INSTALLABLE.len()] {
    AgentLoginProvider::INSTALLABLE.map(|provider| {
        (
            provider,
            StepFailure {
                stage: FailureStage::Status,
                cause,
            },
        )
    })
}

/// What a pass's record names: the readiness the pass read and recorded,
/// and each provider's failed step.
#[derive(Debug)]
struct PassRecord {
    previous: Option<ReadinessDocument>,
    document: ReadinessDocument,
    failures: Vec<(AgentLoginProvider, StepFailure)>,
}

/// A provider's state after a pass, the agent login its entry records, and
/// the step that failed on the way there, if one did.
struct Settled<'a> {
    state: AgentLoginState,
    login: Option<RecordedLogin>,
    failure: Option<StepFailure>,
    change: Option<MutexGuard<'a, LoginHoldState>>,
}

impl Settled<'_> {
    const fn new(state: AgentLoginState, login: Option<RecordedLogin>) -> Self {
        Self {
            state,
            login,
            failure: None,
            change: None,
        }
    }

    const fn failed(
        state: AgentLoginState,
        login: Option<RecordedLogin>,
        failure: StepFailure,
    ) -> Self {
        Self {
            state,
            login,
            failure: Some(failure),
            change: None,
        }
    }
}

/// The keys a provider's attributes have in the record.
struct ProviderKeys {
    state: &'static str,
    generation: &'static str,
    failure_stage: &'static str,
    failure_cause: &'static str,
    http_status: &'static str,
}

impl ProviderKeys {
    /// The keys of an installable provider; a brokered provider has none.
    const fn of(provider: AgentLoginProvider) -> Option<Self> {
        Some(match provider {
            AgentLoginProvider::Codex => Self {
                state: attribute::AGENT_LOGIN_CODEX_STATE,
                generation: attribute::AGENT_LOGIN_CODEX_GENERATION,
                failure_stage: attribute::AGENT_LOGIN_CODEX_FAILURE_STAGE,
                failure_cause: attribute::AGENT_LOGIN_CODEX_FAILURE_CAUSE,
                http_status: attribute::AGENT_LOGIN_CODEX_HTTP_STATUS,
            },
            AgentLoginProvider::ClaudeCode
            | AgentLoginProvider::Github
            | AgentLoginProvider::Gitlab
            | AgentLoginProvider::Linear => {
                return None;
            }
        })
    }
}

fn agent_login_id(login: &LoginReadiness) -> Option<&str> {
    login.login.as_ref().map(|recorded| match recorded {
        RecordedLogin::Installed(installation) => installation.agent_login_id.as_str(),
        RecordedLogin::Named(agent_login_id) => agent_login_id.as_str(),
    })
}

#[cfg(test)]
mod tests;
