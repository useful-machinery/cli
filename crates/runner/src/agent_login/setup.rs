//! Setup exchanges sign-in readiness with Cloud and checks declared host credentials.
//! A pass defers sign-in installation or removal while a step holds that sign-in.
//! Admission obtains the assignment's grant tokens outside host mode. Passes
//! remove grant files for assignments the runner no longer holds and mark their
//! readiness ended. Setup serializes readiness writes with admission and refresh.

use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use opentelemetry::KeyValue;
use time::OffsetDateTime;
use useful_execution::{ClaudeCodeCloudProvider, HarnessLoginOutcome};

use super::check::{CHECK_ALLOWANCE, LoginCheck, LoginCheckOutcome};
use super::cloud::{
    AgentLoginCloud, AssignmentSignInAnswer, CloudFailure, CredentialPicksFailure,
    CredentialPicksRequest, HostDeclaration, HostDeclarationCheck, HostDeclarationReport,
    HttpAgentLoginCloud, TokenFailureReportFailure, TokenFailureRequest,
};
use super::directory::{self, LoginDirectory};
use super::grant_token::{self, AssignmentGrantTokens, TokenFiles};
use super::hold::{LoginHold, LoginHolds};
use super::mode::CredentialModeCell;
use super::readiness::{
    self, HostDeclarationReadiness, LastUse, ReadinessDocument, ReadinessError, UseOutcome,
};
use super::sign_in::{ExchangeFailure, SignInProgram, SignInSelection, SignIns};
use super::{FailureCause, ServiceEnvironment};
use crate::control_protocol::{
    AgentLoginProvider, CredentialMode, DeclarationState, SignInReadiness,
};
use crate::enrollment::remove_leftover_temporary_files;
use crate::runner_http;
use crate::runner_http::ServingTarget;
use crate::service::Sleeper;
use crate::telemetry::{self, Outcome, Recorder, attribute};

/// The record a pass writes when it fails.
pub(crate) const SETUP_EVENT: &str = "runner.agent_login_setup";

/// The record of a credential pick report Cloud did not
/// take.
pub(crate) const CREDENTIAL_SOURCES_EVENT: &str = "runner.credential_sources";

/// An API key outcome report Cloud could not record.
const TOKEN_FAILURE_REPORT_EVENT: &str = "runner.credential_token_failure";

/// A pass can exchange sign-ins and report host declarations, each bounded
/// by the request timeout.
const PASS_BOUND: Duration = Duration::from_secs(runner_http::REQUEST_TIMEOUT.as_secs() * 2);
const SIGN_IN_POLL_INTERVAL: Duration = Duration::from_secs(1);
const SIGN_IN_EXCHANGE_EVENT: &str = "runner.sign_in_exchange";

/// A pass already running, the sync pass, one check per host declaration,
/// and the second pass that records any answers.
pub(crate) const SYNC_BOUND: Duration = Duration::from_secs(
    PASS_BOUND.as_secs() * 3
        + CHECK_ALLOWANCE.as_secs() * ClaudeCodeCloudProvider::ALL.len() as u64,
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
    /// Removing legacy credential files.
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

/// Who asked for a setup, which decides the host declarations it checks.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SetupCaller {
    /// Explicit sync checks every found declaration.
    Sync,
    /// Scheduled setup checks each newly found declaration.
    Schedule,
}

/// The outcome and credential mode of the setup pass.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct SetupAnswer {
    pub(crate) outcome: SetupOutcome,
    pub(crate) mode: Option<CredentialMode>,
}

/// What a pass did.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum SetupOutcome {
    /// A held sign-in needed a change. The document includes what the pass
    /// settled for other credentials. An ended setup answers without a document.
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
    recorder: Arc<Recorder>,
    /// The credential mode the runner goes by, which a periodic or `sync`
    /// setup reads once where it begins.
    credential_mode: Arc<CredentialModeCell>,
}

impl SetupDependencies {
    /// Uses the serving target for Cloud requests, `check` for host declarations, and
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

    /// Uses `cloud` for runner credentials and `check` for host declarations.
    /// Readiness and credentials live beside `runner_state_path`.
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
            recorder,
            credential_mode: Arc::default(),
        }
    }

    pub(crate) fn with_sign_ins(
        mut self,
        claude: Option<SignInProgram>,
        codex: Option<SignInProgram>,
    ) -> io::Result<Self> {
        self.directory.remove_tree(&self.directory.codex_logins())?;
        self.directory
            .remove_tree(&self.directory.legacy_codex_home())?;
        self.sign_ins = Some(SignIns::open(
            tokio::runtime::Handle::current(),
            &self.directory,
            claude,
            codex,
            Arc::clone(&self.recorder),
        )?);
        Ok(self)
    }

    pub(crate) fn step_view_roots(&self) -> Vec<useful_execution::StepViewRoot> {
        self.sign_ins.iter().map(SignIns::step_view_root).collect()
    }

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
        self.holds
            .release_sign_in(assignment_id, lease_id, last_use);
    }

    pub(super) fn assignment_sign_in(
        &self,
        boot_id: &str,
        assignment_id: &str,
        provider: AgentLoginProvider,
    ) -> Result<AssignmentSignInAnswer, CloudFailure> {
        self.dependencies
            .cloud
            .assignment_sign_in(boot_id, assignment_id, provider)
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
        self.install_sign_in_for_provider(id, generation, AgentLoginProvider::ClaudeCode)
    }

    #[cfg(test)]
    pub(crate) fn install_sign_in_for_provider(
        &self,
        id: &str,
        generation: u64,
        provider: AgentLoginProvider,
    ) -> PathBuf {
        self.dependencies
            .sign_ins
            .as_ref()
            .unwrap()
            .install_for_test(id, generation, provider)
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
    pub(crate) fn hold_codex_sign_in_for_test(&self, id: &str, generation: u64) {
        assert!(
            self.hold_sign_in(
                "step",
                LoginHold {
                    assignment_id: "assignment".to_owned(),
                    command_epoch: 1,
                    provider: AgentLoginProvider::Codex,
                    agent_login_id: id.to_owned(),
                    generation,
                },
                false,
            )
            .is_some()
        );
    }

    #[cfg(test)]
    pub(crate) fn clear_test_sign_in_hold(&self) {
        self.release_login("assignment", "step", None);
    }

    /// Ends the setup: a later `set_up` answers `Busy` without a thread,
    /// and a setup still running makes no further Cloud request, install,
    /// removal or declaration check.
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
    /// `Busy` when a held sign-in needed a change or the setup has ended.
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
            mode: None,
        };
        if let Err(error) = started {
            self.record_failure(PassStage::Spawn, error.kind());
            return failed();
        }
        receiver.await.unwrap_or_else(|_| failed())
    }

    /// Makes a pass under the pass lock, then checks declarations outside it
    /// so admission can proceed. A second pass records any answered check.
    fn set_up_blocking(&self, caller: SetupCaller) -> SetupAnswer {
        let (outcome, earlier, mode) = {
            let _pass = self.pass.lock().unwrap_or_else(PoisonError::into_inner);
            let mode = self.dependencies.credential_mode.mode();
            let earlier = ReadinessDocument::load(&self.dependencies.readiness_path)
                .ok()
                .flatten();
            (self.pass_recording(mode), earlier, mode)
        };
        let noted = match &outcome {
            SetupOutcome::Recorded(first) | SetupOutcome::Busy(Some(first)) => {
                self.check_declarations(caller, earlier.as_ref(), first)
            }
            SetupOutcome::Busy(None) | SetupOutcome::Failed => false,
        };
        let outcome = if noted {
            let _pass = self.pass.lock().unwrap_or_else(PoisonError::into_inner);
            match self.pass_recording(self.dependencies.credential_mode.mode()) {
                SetupOutcome::Busy(None) => outcome,
                second => second,
            }
        } else {
            outcome
        };
        SetupAnswer { outcome, mode }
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

    /// Refreshes sign-ins and declared credentials for host and Cloud admissions.
    /// Under the same lock, requests the assignment's grant tokens outside host mode.
    pub(crate) fn set_up_admission(
        self: &Arc<Self>,
        mode: Option<CredentialMode>,
        boot_id: &str,
        run_id: &str,
        assignment_id: &str,
    ) -> AdmissionSetup {
        let mut pass = self.pass.lock().unwrap_or_else(PoisonError::into_inner);
        let agent_logins = self.admission_pass(mode);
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
    /// provider's entry for the run in the readiness document. The caller holds
    /// the pass lock, whose `recording` it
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
                unknown: Vec::new(),
                declarations: Vec::new(),
                sign_ins: Vec::new(),
            },
        };
        document.updated_at = now;
        (previous, document)
    }

    /// Host and Cloud admissions refresh sign-ins and declarations under the pass lock.
    fn admission_pass(&self, mode: Option<CredentialMode>) -> Option<SetupOutcome> {
        mode.map(|_| self.pass_recording(mode))
    }

    /// Reads and replaces readiness while the caller holds the pass lock.
    fn pass_recording(&self, mode: Option<CredentialMode>) -> SetupOutcome {
        if !self.gate.none_working() {
            return SetupOutcome::Busy(None);
        }
        self.remove_leftover_temporary_files();
        if let Err(error) = self
            .dependencies
            .directory
            .remove_legacy_claude_code_token()
        {
            self.record_failure(PassStage::Cleanup, error.kind());
            return SetupOutcome::Failed;
        }
        self.grant_files.remove_leftovers();
        let now = (self.clock)();
        let path = &self.dependencies.readiness_path;
        let previous = match ReadinessDocument::load(path) {
            Ok(previous) => previous,
            // A record that is not the runner's document vouches for nothing.
            // The runner's directory is its own, so the pass goes on as if
            // nothing were recorded, once the invalid record is gone.
            // A record an I/O failure kept the pass from reading stays in place,
            // and the pass fails.
            Err(error) => {
                self.record_failure(PassStage::Load, error.kind());
                if !error.replaceable() || directory::remove_file(path).is_err() {
                    return SetupOutcome::Failed;
                }
                None
            }
        };
        let previous = previous.as_ref();
        let (sign_ins, sign_ins_busy) = self.exchange_sign_ins(
            mode,
            Some(previous.map_or(&[], |document| document.sign_ins.as_slice())),
        );
        if self.gate.threads.ended() {
            return SetupOutcome::Busy(None);
        }
        let holds_none = !self.grant_files.holds_any();
        let mut document = previous.cloned().unwrap_or_else(|| ReadinessDocument {
            updated_at: now,
            unknown: Vec::new(),
            declarations: Vec::new(),
            sign_ins: Vec::new(),
        });
        document.updated_at = now;
        document.sign_ins = sign_ins;
        if holds_none {
            document.end_grants(now);
        }
        let host = mode == Some(CredentialMode::Host);
        document.declarations = if host {
            Vec::new()
        } else {
            self.refresh_declarations(&document.declarations)
        };
        if self.gate.threads.ended() {
            return SetupOutcome::Busy(None);
        }
        if !self.write(&document) {
            return SetupOutcome::Failed;
        }
        if sign_ins_busy {
            SetupOutcome::Busy(Some(document))
        } else {
            SetupOutcome::Recorded(document)
        }
    }

    /// Removes the temporary files a write of the pass's own left when its
    /// process was killed before the rename, which may hold login material:
    /// the readiness document's beside the state; the token files an
    /// earlier release wrote there, in the runner's
    /// directory; and the token files' in each held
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

    fn write(&self, document: &ReadinessDocument) -> bool {
        match document.write(&self.dependencies.readiness_path) {
            Ok(()) => true,
            Err(error) => {
                self.record_failure(PassStage::Write, error.kind());
                false
            }
        }
    }

    /// Writes the record of a pass that failed at `stage` with an I/O
    /// failure of `kind`. A load failure of a document that is not the
    /// runner's is followed by the rest of the pass.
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

#[cfg(test)]
mod tests;
