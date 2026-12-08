//! The grant tokens of each assignment the serving runner holds: at each admission the runner asks Cloud for the
//! assignment's OAuth providers, then for a grant token of each listed provider unless the assignment was
//! admitted in `host`. For `cloud` admissions it also asks for the names in Cloud's provider table. It keeps each
//! token it is issued in a private file of its own
//! in the assignment's own directory of its agent-login directory, records
//! the outcome of each of GitHub, GitLab.com and Linear for the run in the
//! readiness document, and writes a `runner.grant_token`
//! record for each changed state and each failure. A
//! token file is only ever the token of the assignment whose directory holds
//! it: every setup, an admission's included, removes what no
//! assignment the runner holds owns, an admission clears its own
//! assignment's directory before it uses any answer, and the hold an
//! admission returns removes that directory when the assignment ends. The
//! admission offers each token it holds, and its file, to the steps of its
//! workflow that pass their names or, for the runner's own three, declare the
//! provider: the runner's own names for its three, and the names of a listed
//! provider's entry once it has checked them. While the assignment runs, a
//! task the hold owns keeps each file current: it asks again when the wait
//! Cloud named has passed and replaces the file in one step, retries a
//! request Cloud did not answer, removes the file at a refusal or once the
//! held token has expired, and stops when the hold is dropped. Dropping the
//! hold then marks the entries ended, unless a later admission has recorded
//! its own since; a refresh records an entry only while its admission is the
//! last that recorded them.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fs;
use std::io;
use std::os::unix::ffi::OsStringExt as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, PoisonError, Weak};
use std::time::{Duration, Instant};

use opentelemetry::KeyValue;
use time::{OffsetDateTime, UtcOffset, format_description::well_known::Rfc3339};
use tokio::runtime::Handle;
use tokio::sync::{mpsc, watch};
use useful_execution::{
    CLAUDE_CODE_API_KEY_VARIABLE, CLAUDE_CODE_LOGIN_VARIABLE, CLAUDE_CODE_OAUTH_TOKEN_VARIABLE,
    CODEX_LOGIN_VARIABLE, EnvironmentSnapshot, IntegrationAs, IntegrationProvider,
    is_declared_only_environment_name, is_environment_passthrough_name,
};

use super::cloud::{
    AgentLoginCloud, AssignmentSignInAnswer, CloudFailure, CredentialPicksRequest,
    CredentialReason, GrantAccessToken, GrantProvider, GrantProvidersFailure,
    GrantProvidersRequest, GrantTokenFailure, GrantTokenRefusal, GrantTokenRequest, IssuedSecret,
    IssuedToken, IssuedTokenSide, Issuer, ListedProvider, SecretFailure, SecretRefusal,
    SecretRequest, TokenFailureOutcome, TokenFailureRequest,
};
use super::codex;
use super::directory::{self, LoginDirectory};
use super::readiness::{GrantReadiness, IssuedGrant, ReadinessDocument, brokered_providers};
use super::setup::AgentLoginSetup;
use super::step::CredentialPickRecord;
use super::{FailureCause, ServiceEnvironment, credential_source};
use crate::control_protocol::{
    AgentLoginProvider, AgentLoginState, CredentialMode, OverviewCloudWait, OverviewCloudWaitStep,
};
use crate::service::{Backoff, Sleeper};
use crate::telemetry::{self, Outcome, Recorder, attribute};

/// The record of a changed grant-token state or a failure.
pub(crate) const GRANT_TOKEN_EVENT: &str = "runner.grant_token";

/// The current credential waits of one assignment. A caller keeps its returned guard
/// through retries, so it leaves the record on every success, refusal or cancellation.
#[derive(Clone, Default)]
pub(crate) struct CloudWaits(Arc<Mutex<Vec<Weak<CloudWait>>>>);

pub(crate) struct CloudWait {
    since: OffsetDateTime,
    step: Option<OverviewCloudWaitStep>,
}

impl CloudWaits {
    pub(crate) fn begin(
        &self,
        since: OffsetDateTime,
        step: Option<(&str, &str)>,
    ) -> Arc<CloudWait> {
        let wait = Arc::new(CloudWait {
            since,
            step: step.map(|(workflow_path, step)| OverviewCloudWaitStep {
                workflow_path: workflow_path.to_owned(),
                step: step.to_owned(),
            }),
        });
        let mut waits = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        waits.retain(|previous| previous.strong_count() != 0);
        waits.push(Arc::downgrade(&wait));
        wait
    }

    pub(crate) fn read(&self) -> Option<OverviewCloudWait> {
        let waits = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let active = waits.iter().filter_map(Weak::upgrade).collect::<Vec<_>>();
        let since = active.iter().map(|wait| wait.since).min()?;
        let since = since.to_offset(UtcOffset::UTC).format(&Rfc3339).ok()?;
        let steps = active
            .iter()
            .filter_map(|wait| wait.step.clone())
            .collect::<BTreeSet<_>>();
        Some(OverviewCloudWait {
            since,
            steps: steps.into_iter().collect(),
        })
    }
}

/// The variables each of the runner's three providers' grant token is offered as,
/// whatever Cloud's list names them: the token, and the path of its file. The host
/// provides a provider while the service environment carries either. They are the names
/// the engine delivers for a declared integration of the provider.
pub(super) const OFFERED_VARIABLES: [(AgentLoginProvider, &str, &str); 3] = [
    (AgentLoginProvider::Github, "GH_TOKEN", "GH_TOKEN_FILE"),
    (
        AgentLoginProvider::Gitlab,
        "GITLAB_TOKEN",
        "GITLAB_TOKEN_FILE",
    ),
    (
        AgentLoginProvider::Linear,
        "USEFUL_LINEAR_ACCESS_TOKEN",
        "USEFUL_LINEAR_ACCESS_TOKEN_FILE",
    ),
];

/// The least a refresh waits before asking again after an answer,
/// and the wait after the first failure in a row.
const MINIMUM_WAIT: Duration = Duration::from_secs(5);

/// The longest wait after a failure: each failure in a row doubles the wait
/// from `MINIMUM_WAIT` up to this.
const MAXIMUM_RETRY: Duration = Duration::from_secs(5 * 60);

/// The status Cloud refuses `assignment_not_current` with, which a record
/// of that failed request carries.
const ASSIGNMENT_NOT_CURRENT_STATUS: u16 = 409;

/// An admission's OAuth provider list and, in `cloud` mode, the provider table's names.
type Lists = (
    Result<Vec<ListedProvider>, GrantProvidersFailure>,
    Option<CredentialProviders>,
);

/// What Cloud answered for the names of every row of its provider table: the rows, whose names the runner has not yet checked, or
/// the failure of a list Cloud did not answer usefully.
pub(crate) type CredentialProviders = Result<Vec<ListedProvider>, GrantProvidersFailure>;

/// Which of an assignment's requests a record is of.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Phase {
    /// The request its admission makes.
    Admission,
    /// A request made to keep a held token current while it runs.
    Refresh,
}

impl Phase {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Admission => "admission",
            Self::Refresh => "refresh",
        }
    }
}

/// Where a grant token's setup failed, as its record names it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Stage {
    /// Asking Cloud for the assignment's providers.
    List,
    /// Asking Cloud for the token.
    Issue,
    /// Keeping it in its file.
    Write,
    /// Removing the provider's file, or what was at its assignment's
    /// directory.
    Remove,
}

impl Stage {
    const fn as_str(self) -> &'static str {
        match self {
            Self::List => "list",
            Self::Issue => "issue",
            Self::Write => "write",
            Self::Remove => "remove",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Failure {
    stage: Stage,
    cause: FailureCause,
}

impl Failure {
    fn io(stage: Stage, error: &io::Error) -> Self {
        Self {
            stage,
            cause: FailureCause::Io(error.kind()),
        }
    }
}

/// The provider as a `runner.grant_token` record names it
/// (`um.grant_token.provider`): `github`, `gitlab` or `linear` for the
/// runner's three, as they have always been recorded, and Cloud's id for
/// any other provider.
fn record_name(provider: &GrantProvider) -> &str {
    match provider.agent_login_provider() {
        Some(provider) => provider.as_str(),
        None => provider.cloud_id(),
    }
}

/// A provider whose grant token the runner asks Cloud for, with the two
/// names `offer` offers the token and the path of its file under: the
/// runner's own for its three, the checked names of a provider listed by
/// Cloud, or the built-in names of a coding agent's key service first asked at a step.
#[derive(Clone, Debug, Eq, PartialEq)]
struct Offering {
    provider: GrantProvider,
    variable: String,
    file_variable: String,
}

/// Reviewed key services requested by a step that declares their coding agent.
const AGENT_KEY_SERVICES: [(IntegrationProvider, &str, &str, &str); 2] = [
    (
        IntegrationProvider::ClaudeCode,
        "anthropic",
        CLAUDE_CODE_API_KEY_VARIABLE,
        "ANTHROPIC_API_KEY_FILE",
    ),
    (
        IntegrationProvider::Codex,
        "openai",
        "OPENAI_API_KEY",
        "OPENAI_API_KEY_FILE",
    ),
];

pub(crate) fn key_service(agent: IntegrationProvider) -> Option<&'static str> {
    AGENT_KEY_SERVICES
        .into_iter()
        .find_map(|(provider, id, _, _)| (provider == agent).then_some(id))
}

fn is_key_service(id: &str) -> bool {
    AGENT_KEY_SERVICES
        .iter()
        .any(|(_, service, _, _)| *service == id)
}

impl Offering {
    /// One of the runner's three under its own names; `None` for an
    /// installable provider, which has no grant token.
    fn runner(provider: AgentLoginProvider) -> Option<Self> {
        let (_, variable, file_variable) = OFFERED_VARIABLES
            .into_iter()
            .find(|(offered, _, _)| *offered == provider)?;
        Some(Self {
            provider: GrantProvider::try_from(provider).ok()?,
            variable: variable.to_owned(),
            file_variable: file_variable.to_owned(),
        })
    }

    fn names(&self) -> Vec<String> {
        vec![self.variable.clone(), self.file_variable.clone()]
    }
}

/// Whether the entry of a provider other than the runner's three may offer
/// its token under `variable` and `file_variable`: the two differ, and
/// each is a name a step receives only by declaring it, is neither name
/// the runner sets for an agent login, is no name of the runner's three,
/// and is no name of a configured entry before it in the list, `earlier`,
/// whether or not that entry was used.
fn usable_names(variable: &str, file_variable: &str, earlier: &[&str]) -> bool {
    variable != file_variable
        && [variable, file_variable].into_iter().all(|name| {
            is_declared_only_environment_name(name)
                && name != CODEX_LOGIN_VARIABLE
                && name != CLAUDE_CODE_LOGIN_VARIABLE
                && name != CLAUDE_CODE_OAUTH_TOKEN_VARIABLE
                && !OFFERED_VARIABLES
                    .iter()
                    .any(|&(_, own, own_file)| name == own || name == own_file)
                && !earlier.contains(&name)
        })
}

/// The runner's grant token files and the assignments it holds, whose
/// directories hold them. Every write and removal of a token file is made
/// under its lock, so the end of one assignment never removes the files of
/// another.
pub(crate) struct TokenFiles {
    directory: LoginDirectory,
    recorder: Arc<Recorder>,
    /// Each assignment the runner holds, from its admission's registration,
    /// made before it asks Cloud, to its hold's end.
    held: Mutex<BTreeSet<String>>,
}

impl TokenFiles {
    pub(crate) fn new(directory: LoginDirectory, recorder: Arc<Recorder>) -> Self {
        Self {
            directory,
            recorder,
            held: Mutex::new(BTreeSet::new()),
        }
    }

    fn held(&self) -> std::sync::MutexGuard<'_, BTreeSet<String>> {
        self.held.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether the runner holds `assignment_id`.
    fn holds(&self, assignment_id: &str) -> bool {
        self.held().contains(assignment_id)
    }

    /// Whether the runner holds any assignment: while it does, no setup
    /// marks an entry ended.
    pub(crate) fn holds_any(&self) -> bool {
        !self.held().is_empty()
    }

    /// The ID of each assignment the runner holds.
    pub(crate) fn held_assignments(&self) -> Vec<String> {
        self.held().iter().cloned().collect()
    }

    /// Removes whatever is at `path` in the runner's directory. A directory
    /// that is not a real directory holds no file of the runner's, so there
    /// is nothing to remove from it.
    fn remove_at(&self, path: &Path) -> io::Result<()> {
        match self.directory.remove_tree(path) {
            Err(error) if error.kind() == io::ErrorKind::NotADirectory => Ok(()),
            removed => removed,
        }
    }

    /// Removes what no assignment in `held` owns: the token files and
    /// `grant-tokens` an earlier release kept at fixed names, and every
    /// entry of `assignments`, whatever it is, whose name is not a held
    /// assignment's, or `assignments` itself when it is not a real
    /// directory. Each it cannot remove is recorded with no provider.
    fn remove_unowned(&self, held: &BTreeSet<String>) {
        for path in self.directory.earlier_grant_tokens() {
            if let Err(error) = self.remove_at(&path) {
                self.record_removal_failure(None, None, &error);
            }
        }
        let assignments = self.directory.assignments();
        if !directory::real_directory(&assignments) {
            if let Err(error) = self.remove_at(&assignments) {
                self.record_removal_failure(None, None, &error);
            }
            return;
        }
        let entries = match fs::read_dir(&assignments) {
            Ok(entries) => entries,
            Err(error) => {
                self.record_removal_failure(None, None, &error);
                return;
            }
        };
        for entry in entries {
            let removed = entry.and_then(|entry| {
                let owned = entry
                    .file_name()
                    .to_str()
                    .is_some_and(|name| held.contains(name));
                if owned {
                    Ok(())
                } else {
                    self.remove_at(&entry.path())
                }
            });
            if let Err(error) = removed {
                self.record_removal_failure(None, None, &error);
            }
        }
    }

    /// Removes what no assignment the runner holds owns, at a
    /// setup; nothing of a held assignment is touched.
    pub(crate) fn remove_leftovers(&self) {
        let held = self.held();
        self.remove_unowned(&held);
    }

    /// Registers the assignment `assignment_id` an admission is admitting,
    /// removes what no held assignment owns and clears whatever is at the
    /// assignment's own directory; answers the failure to clear it.
    fn admit(&self, assignment_id: &str) -> Option<Failure> {
        let mut held = self.held();
        held.insert(assignment_id.to_owned());
        self.remove_unowned(&held);
        // Anything but an assignment ID has no directory, and each write
        // for it fails.
        let own = self.directory.assignment(assignment_id)?;
        self.remove_at(&own)
            .err()
            .map(|error| Failure::io(Stage::Remove, &error))
    }

    /// Removes the directory of the assignment `assignment_id`, with every
    /// token file in it, and no longer counts it held; a directory it cannot
    /// remove is recorded with the assignment and no provider, and is
    /// removed by the next setup.
    fn release(&self, assignment_id: &str) {
        let mut held = self.held();
        if let Some(own) = self.directory.assignment(assignment_id)
            && let Err(error) = self.remove_at(&own)
        {
            self.record_removal_failure(None, Some(assignment_id), &error);
        }
        held.remove(assignment_id);
    }

    /// Records a token file or directory that could not be removed, with
    /// the provider as its record names it when one is known.
    fn record_removal_failure(
        &self,
        provider: Option<&str>,
        assignment_id: Option<&str>,
        error: &io::Error,
    ) {
        self.record_failure(provider, assignment_id, Failure::io(Stage::Remove, error));
    }

    /// Records `failure` with the provider and the assignment where they are known.
    fn record_failure(
        &self,
        provider: Option<&str>,
        assignment_id: Option<&str>,
        failure: Failure,
    ) {
        let mut attributes: Vec<KeyValue> = provider
            .map(|provider| KeyValue::new(attribute::GRANT_TOKEN_PROVIDER, provider.to_owned()))
            .into_iter()
            .collect();
        attributes.extend(failure_attributes(failure));
        attributes.extend(assignment_id.map(|assignment_id| {
            KeyValue::new(attribute::ASSIGNMENT_ID, assignment_id.to_owned())
        }));
        self.recorder
            .start(GRANT_TOKEN_EVENT, attributes)
            .finish(Outcome::Failure);
    }
}

/// A token the runner kept in its file, the provider and the two names it
/// is offered under, what Cloud issued it under, and the wait Cloud
/// named with it.
#[derive(Clone, Debug)]
pub(super) struct HeldToken {
    offering: Offering,
    asked_at: IntegrationAs,
    pub(super) side: IssuedTokenSide,
    /// The grant or `github`'s installation, as issued, which the run's credential picks name.
    pub(super) issuer: Issuer,
    file: PathBuf,
    pub(super) generation: u64,
    expires_at: OffsetDateTime,
    refresh_after: Duration,
}

impl HeldToken {
    pub(super) fn environment(&self, token: &GrantAccessToken) -> [(OsString, OsString); 2] {
        [
            (
                OsString::from(&self.offering.variable),
                OsString::from_vec(token.as_bytes().to_vec()),
            ),
            (
                OsString::from(&self.offering.file_variable),
                self.file.as_os_str().to_owned(),
            ),
        ]
    }
}

/// What an admission holds of its assignment's grant tokens, which the manager
/// holds with the assignment until it ends, whether or not it kept a token. It is
/// made before the admission registers the assignment in `TokenFiles`, so
/// whatever ends the admission ends the registration with it: dropping it stops
/// its refresh task, then removes the assignment's directory, with every token
/// file in it, no longer counts the assignment held and marks the entries its
/// admission recorded ended, on a blocking thread when there is a runtime to run
/// one on.
pub(crate) struct AssignmentGrantTokens {
    files: Arc<TokenFiles>,
    /// The setup each refresh is made and recorded through, and the end
    /// marked through.
    setup: Weak<AgentLoginSetup>,
    run_id: String,
    assignment_id: String,
    /// Each token the admission kept.
    held: Vec<HeldToken>,
    step_tokens: Option<Arc<StepTokens>>,
    /// What Cloud answered for the provider table's names, which only an
    /// admission in `cloud` asks; `None` for any other.
    credential_providers: Option<CredentialProviders>,
    /// The task keeping the files current, once started.
    refresh: Option<GrantTokenRefresh>,
    reporter: Option<tokio::task::JoinHandle<()>>,
    /// Where each readiness document a refresh or the end records is
    /// published, once given.
    publish: Option<PublishReadiness>,
}

/// What a refresh, and the end of the assignment, publishes each readiness
/// document it records to: the live status, so that `useful runner show`
/// shows it without waiting for a pass.
pub(crate) type PublishReadiness = Arc<dyn Fn(&ReadinessDocument) + Send + Sync>;

impl AssignmentGrantTokens {
    /// The token of one of the runner's three the admission kept, if it
    /// kept one.
    fn held(&self, provider: AgentLoginProvider) -> Option<&HeldToken> {
        self.held
            .iter()
            .find(|held| held.offering.provider.agent_login_provider() == Some(provider))
    }

    /// The file the admission kept the provider's token in, if it kept one.
    fn file(&self, provider: AgentLoginProvider) -> Option<&Path> {
        self.held(provider).map(|held| held.file.as_path())
    }

    /// The provider's token as its file holds it now: what `offer` offers;
    /// none when the admission kept no token of it or the file no longer
    /// holds one of its form.
    fn read_back(&self, provider: AgentLoginProvider) -> Option<GrantAccessToken> {
        read_token(self.file(provider)?)
    }

    /// Whether the admission holds a token of the provider it can read
    /// back, which `offer` offers.
    pub(crate) fn holds(&self, provider: AgentLoginProvider) -> bool {
        self.read_back(provider).is_some()
    }

    /// What the admission's token of the provider was issued under, if it
    /// kept one.
    pub(crate) fn issuer(&self, provider: AgentLoginProvider) -> Option<&Issuer> {
        self.held(provider).map(|held| &held.issuer)
    }

    /// Both names of each token the admission kept, which an assignment admitted in `cloud` blocks.
    pub(crate) fn offered_names(&self) -> impl Iterator<Item = &str> {
        self.held
            .iter()
            .map(|held| &held.offering)
            .flat_map(|offering| [offering.variable.as_str(), offering.file_variable.as_str()])
    }

    /// What Cloud answered the admission for the provider table's names: the rows it can trust, each id a provider id at most
    /// once, or the failure of a list it cannot; `None` where the admission
    /// did not ask, which only one in `cloud` does.
    pub(crate) fn credential_providers(&self) -> Option<&CredentialProviders> {
        self.credential_providers.as_ref()
    }

    /// Publishes with `publish` each readiness document a refresh of this
    /// hold records, and the one its end records.
    pub(crate) fn publish_with(&mut self, publish: PublishReadiness) {
        self.publish = Some(publish);
    }

    pub(super) fn step_tokens(&self) -> Option<Weak<StepTokens>> {
        self.step_tokens.as_ref().map(Arc::downgrade)
    }

    pub(crate) fn stop_waiting(&self) {
        if let Some(tokens) = &self.step_tokens {
            tokens.status.send_replace(HoldStatus::Stopping);
        }
    }

    pub(crate) fn observe_cloud_waits(&self, waits: CloudWaits) {
        if let Some(tokens) = &self.step_tokens {
            let _ = tokens.cloud_waits.set(waits);
        }
    }

    /// Starts the reporter that follows this hold's step credential picks.
    pub(crate) fn start_reporting(&mut self) {
        if let (None, Some(tokens), Ok(runtime)) = (
            &self.reporter,
            self.step_tokens.clone(),
            tokio::runtime::Handle::try_current(),
        ) {
            self.reporter = Some(runtime.spawn(tokens.report_picks()));
        }
    }

    /// Starts refreshing admission and step tokens while the assignment is held.
    pub(crate) fn keep_current(&mut self, sleeper: Arc<dyn Sleeper>) {
        if self.refresh.is_some() {
            return;
        }
        let Some(tokens) = self.step_tokens.clone() else {
            return;
        };
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let _ = tokens
            .retry_delay
            .set((runtime.clone(), Arc::clone(&sleeper)));
        let started = sleeper.now();
        let due = self
            .held
            .iter()
            .map(|held| Due::Grant(GrantDue::new(held, started, TokenFile::Admission, 0)))
            .collect();
        let receiver = tokens
            .receiver
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(receiver) = receiver {
            self.refresh = Some(GrantTokenRefresh {
                task: runtime.spawn(tokens.keep_current(
                    due,
                    receiver,
                    sleeper,
                    self.publish.clone(),
                )),
            });
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum TokenFile {
    Admission,
    Step(IntegrationAs),
}

fn side_index(side: IntegrationAs) -> usize {
    match side {
        IntegrationAs::Any => 0,
        IntegrationAs::Member => 1,
        IntegrationAs::Org => 2,
    }
}

fn side_directory(side: IntegrationAs) -> &'static str {
    match side {
        IntegrationAs::Any => "any",
        IntegrationAs::Member => "member",
        IntegrationAs::Org => "org",
    }
}

fn concrete_side(side: IssuedTokenSide) -> IntegrationAs {
    match side {
        IssuedTokenSide::Member => IntegrationAs::Member,
        IssuedTokenSide::Org => IntegrationAs::Org,
    }
}

#[derive(Default)]
struct TokenSlot {
    held: Option<HeldToken>,
    /// Rejects a queued refresh from before a step replaced a file.
    revisions: [u64; 2],
    /// Once a step sees the admission file, its refresh must keep the same side.
    admission_side: Option<IssuedTokenSide>,
    failure: Option<GrantTokenFailure>,
}

impl TokenSlot {
    fn revision(&mut self, side: IssuedTokenSide) -> &mut u64 {
        match side {
            IssuedTokenSide::Member => &mut self.revisions[0],
            IssuedTokenSide::Org => &mut self.revisions[1],
        }
    }
}

struct ProviderTokens {
    offering: Offering,
    slots: [Mutex<TokenSlot>; 3],
}

#[derive(Clone, Debug)]
pub(super) struct HeldSecret {
    pub(super) secret_id: String,
    pub(super) side: IssuedTokenSide,
    version: u64,
    file: PathBuf,
    expires_at: OffsetDateTime,
}

impl HeldSecret {
    pub(super) fn environment(
        &self,
        key: &str,
        value: &GrantAccessToken,
    ) -> [(OsString, OsString); 2] {
        [
            (key.into(), OsString::from_vec(value.as_bytes().to_vec())),
            (
                format!("{key}_FILE").into(),
                self.file.as_os_str().to_owned(),
            ),
        ]
    }
}

#[derive(Default)]
struct SecretSlot {
    held: Option<HeldSecret>,
    revision: u64,
    failure: Option<SecretFailure>,
}

type SecretSlots = [Mutex<SecretSlot>; 3];

#[derive(Clone)]
struct SecretSchedule {
    key: String,
    side: IntegrationAs,
    revision: u64,
    refresh_after: Duration,
    expires_at: OffsetDateTime,
}

pub(super) struct StepTokens {
    pub(super) setup: Weak<AgentLoginSetup>,
    files: Arc<TokenFiles>,
    boot_id: String,
    run_id: String,
    pub(super) assignment_id: String,
    status: watch::Sender<HoldStatus>,
    cloud_waits: OnceLock<CloudWaits>,
    assignment_has_member: OnceLock<bool>,
    run_actor_request: Mutex<()>,
    retry_delay: OnceLock<(Handle, Arc<dyn Sleeper>)>,
    pub(super) picks: CredentialPickRecord,
    providers: Mutex<BTreeMap<String, Arc<ProviderTokens>>>,
    secrets: Mutex<BTreeMap<String, Arc<SecretSlots>>>,
    scheduled: mpsc::UnboundedSender<Scheduled>,
    receiver: Mutex<Option<mpsc::UnboundedReceiver<Scheduled>>>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum HoldStatus {
    Active,
    Stopping,
    Ended,
}

enum Scheduled {
    Grant {
        held: HeldToken,
        kind: TokenFile,
        revision: u64,
    },
    Secret(SecretSchedule),
}

pub(super) fn hold_ended() -> io::Error {
    io::Error::new(
        io::ErrorKind::NotConnected,
        "the assignment credential hold has ended",
    )
}

#[derive(Default)]
pub(super) struct StepTokenAnswer {
    pub(super) token: Option<(HeldToken, StepTokenMaterial)>,
    pub(super) failure: Option<GrantTokenFailure>,
    pub(super) provider_names: Vec<String>,
}

pub(super) struct StepSecretAnswer {
    pub(super) secret: Option<(HeldSecret, GrantAccessToken)>,
    pub(super) failure: Option<SecretFailure>,
}

pub(super) enum StepTokenMaterial {
    Token(GrantAccessToken),
    CodexHome(PathBuf),
}

fn retryable_cloud_failure(failure: GrantTokenFailure) -> bool {
    matches!(
        failure,
        GrantTokenFailure::Cloud(CloudFailure::Transport | CloudFailure::Status(429 | 500..=599))
    )
}

impl StepTokens {
    fn new(
        asking: &Asking<'_>,
        setup: Weak<AgentLoginSetup>,
        offerings: Vec<Offering>,
        held: &[HeldToken],
    ) -> Self {
        let (scheduled, receiver) = mpsc::unbounded_channel();
        let defaults = brokered_providers().filter_map(Offering::runner);
        let mut providers = BTreeMap::new();
        for offering in offerings.into_iter().chain(defaults) {
            providers
                .entry(offering.provider.cloud_id().to_owned())
                .or_insert_with(|| {
                    let mut slots = <[TokenSlot; 3]>::default();
                    slots[side_index(IntegrationAs::Any)].held = held
                        .iter()
                        .find(|token| token.offering.provider == offering.provider)
                        .cloned();
                    Arc::new(ProviderTokens {
                        offering,
                        slots: slots.map(Mutex::new),
                    })
                });
        }
        Self {
            setup,
            files: Arc::clone(asking.files),
            boot_id: asking.boot_id.to_owned(),
            run_id: asking.run_id.to_owned(),
            assignment_id: asking.assignment_id.to_owned(),
            status: watch::Sender::new(HoldStatus::Active),
            cloud_waits: OnceLock::new(),
            assignment_has_member: OnceLock::new(),
            run_actor_request: Mutex::new(()),
            retry_delay: OnceLock::new(),
            picks: CredentialPickRecord::default(),
            providers: Mutex::new(providers),
            secrets: Mutex::new(BTreeMap::new()),
            scheduled,
            receiver: Mutex::new(Some(receiver)),
        }
    }

    pub(super) fn ensure_active(&self) -> io::Result<()> {
        if *self.status.borrow() == HoldStatus::Ended {
            Err(hold_ended())
        } else {
            Ok(())
        }
    }

    async fn report_picks(self: Arc<Self>) {
        loop {
            self.picks.changed.notified().await;
            let tokens = Arc::clone(&self);
            // A permit coalesces picks made while this request is in flight.
            let result = tokio::task::spawn_blocking(move || {
                let picks = tokens.picks.snapshot();
                if tokens.ensure_active().is_err() {
                    return;
                }
                if let Some(setup) = tokens.setup.upgrade() {
                    setup.report_credential_picks(&CredentialPicksRequest {
                        boot_id: tokens.boot_id.clone(),
                        assignment_id: tokens.assignment_id.clone(),
                        picks,
                    });
                }
            })
            .await;
            if result.is_err() || self.ensure_active().is_err() {
                return;
            }
        }
    }

    pub(super) fn report_key_failure(
        &self,
        service: &str,
        token_id: String,
        version: u64,
        outcome: TokenFailureOutcome,
    ) {
        let Some(setup) = self.setup.upgrade() else {
            return;
        };
        if self.ensure_active().is_err() {
            return;
        }
        let report = TokenFailureRequest {
            boot_id: self.boot_id.clone(),
            assignment_id: self.assignment_id.clone(),
            token_id,
            version,
            outcome,
        };
        if !setup.report_token_failure(&report) {
            return;
        }
        let Some(provider) = self.provider(service) else {
            return;
        };
        let issuer = Issuer::IntegrationToken(report.token_id);
        for slot in &provider.slots {
            let mut slot = slot.lock().unwrap_or_else(PoisonError::into_inner);
            if slot
                .held
                .as_ref()
                .is_some_and(|held| held.issuer == issuer && held.generation == version)
            {
                // Keep the file owned by its refresh task, which will remove it
                // when Cloud refuses its next request.
                slot.held = None;
                // A wait for the key names why Cloud set it aside.
                slot.failure = Some(GrantTokenFailure::NeedsAttention(match outcome {
                    TokenFailureOutcome::Refused => CredentialReason::Refused,
                    TokenFailureOutcome::Exhausted { .. } => CredentialReason::Exhausted,
                }));
            }
        }
    }

    fn provider(&self, id: &str) -> Option<Arc<ProviderTokens>> {
        self.providers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(id)
            .cloned()
    }

    /// Names from an offering the hold already knows, without asking Cloud.
    pub(super) fn listed_provider_names(
        &self,
        provider: IntegrationProvider,
    ) -> Option<Vec<String>> {
        if !matches!(provider, IntegrationProvider::Listed(_)) || is_key_service(provider.as_str())
        {
            return None;
        }
        self.provider(provider.as_str())
            .map(|provider| provider.offering.names())
    }

    fn discover_provider(
        &self,
        id: &str,
    ) -> io::Result<Result<Arc<ProviderTokens>, GrantTokenFailure>> {
        let setup = self.setup.upgrade().ok_or_else(hold_ended)?;
        let asking = setup.step_token_asking(&self.boot_id, &self.run_id, &self.assignment_id);
        let offering = asking.listed_offering(id);
        self.ensure_active()?;
        Ok(offering.map(|offering| {
            let mut providers = self
                .providers
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            // A concurrent step may already have registered the offering. Use
            // the same slots for requests and refreshes in this hold.
            Arc::clone(providers.entry(id.to_owned()).or_insert_with(|| {
                Arc::new(ProviderTokens {
                    offering,
                    slots: Default::default(),
                })
            }))
        }))
    }

    pub(super) fn resolve(
        &self,
        provider: IntegrationProvider,
        side: IntegrationAs,
        wait_for_cloud: bool,
        step: (&str, &str),
    ) -> io::Result<StepTokenAnswer> {
        self.ensure_active()?;
        let listed = matches!(provider, IntegrationProvider::Listed(_));
        let id = key_service(provider).unwrap_or_else(|| provider.as_str());
        if listed && is_key_service(id) {
            return Ok(StepTokenAnswer {
                failure: Some(GrantTokenFailure::Refused(
                    GrantTokenRefusal::ProviderUnavailable,
                )),
                ..StepTokenAnswer::default()
            });
        }
        self.wait_for_answer(step, || {
            let provider = match self.provider(id) {
                Some(provider) => provider,
                None if listed => match self.discover_provider(id)? {
                    Ok(provider) => provider,
                    Err(failure) if wait_for_cloud && retryable_cloud_failure(failure) => {
                        return Ok(None);
                    }
                    Err(failure) => {
                        return Ok(Some(StepTokenAnswer {
                            failure: Some(failure),
                            ..StepTokenAnswer::default()
                        }));
                    }
                },
                None => return Ok(Some(StepTokenAnswer::default())),
            };
            Ok(self
                .resolve_once(&provider, side, wait_for_cloud)?
                .map(|mut answer| {
                    if listed {
                        answer.provider_names = provider.offering.names();
                    }
                    answer
                }))
        })
    }

    pub(super) fn ask_sign_in(
        &self,
        provider: AgentLoginProvider,
    ) -> io::Result<Result<AssignmentSignInAnswer, CloudFailure>> {
        self.ensure_active()?;
        let setup = self.setup.upgrade().ok_or_else(hold_ended)?;
        let answer = setup.assignment_sign_in(&self.boot_id, &self.assignment_id, provider);
        self.ensure_active()?;
        Ok(answer)
    }

    pub(super) fn assignment_has_member(&self) -> io::Result<bool> {
        // Serialize the first questions from concurrent tree processes. Only a
        // successful response fixes the answer for the lifetime of the hold.
        let _request = self
            .run_actor_request
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        self.ensure_active()?;
        if let Some(&has_member) = self.assignment_has_member.get() {
            return Ok(has_member);
        }
        let setup = self.setup.upgrade().ok_or_else(hold_ended)?;
        let answer = setup.assignment_has_member(&self.boot_id, &self.assignment_id);
        self.ensure_active()?;
        let has_member = answer.map_err(|failure| {
            io::Error::other(format!(
                "ask Cloud whether the run has a member: {failure:?}"
            ))
        })?;
        Ok(*self.assignment_has_member.get_or_init(|| has_member))
    }

    pub(super) fn resolve_sign_in(
        &self,
        provider: AgentLoginProvider,
        step: (&str, &str),
        wait_for_cloud: bool,
    ) -> io::Result<AssignmentSignInAnswer> {
        if wait_for_cloud {
            self.wait_for_answer(step, || Ok(self.ask_sign_in(provider)?.ok()))
        } else {
            Ok(self
                .ask_sign_in(provider)?
                .unwrap_or(AssignmentSignInAnswer::NotSignedIn))
        }
    }

    fn wait_for_answer<T>(
        &self,
        step: (&str, &str),
        mut ask: impl FnMut() -> io::Result<Option<T>>,
    ) -> io::Result<T> {
        let mut backoff = Backoff::new();
        let mut wait = None;
        loop {
            if let Some(answer) = ask()? {
                return Ok(answer);
            }
            let (runtime, sleeper) = self
                .retry_delay
                .get()
                .ok_or_else(|| io::Error::other("step credential retry timer unavailable"))?;
            wait.get_or_insert_with(|| {
                self.cloud_waits
                    .get_or_init(CloudWaits::default)
                    .begin(sleeper.utc_now(), Some(step))
            });
            self.wait_to_retry(backoff.next_delay(), runtime, sleeper.as_ref())?;
        }
    }

    fn wait_to_retry(
        &self,
        delay: Duration,
        runtime: &Handle,
        sleeper: &dyn Sleeper,
    ) -> io::Result<()> {
        let mut status = self.status.subscribe();
        runtime.block_on(async {
            tokio::select! {
                biased;
                _ = status.wait_for(|status| *status != HoldStatus::Active) => Err(hold_ended()),
                () = sleeper.sleep(delay) => Ok(()),
            }
        })
    }

    fn resolve_once(
        &self,
        provider: &ProviderTokens,
        side: IntegrationAs,
        wait_for_cloud: bool,
    ) -> io::Result<Option<StepTokenAnswer>> {
        let mut slot = provider.slots[side_index(side)]
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        self.ensure_active()?;
        let current = slot
            .held
            .as_ref()
            .and_then(|held| read_token(&held.file).map(|token| (held.clone(), token)));
        if let Some((held, _)) = &current
            && side == IntegrationAs::Any
            && slot.revisions == [0, 0]
        {
            slot.admission_side = Some(held.side);
        }
        if let Some((held, _)) = &current
            && (side != IntegrationAs::Any || held.side == IssuedTokenSide::Member)
        {
            return self.step_answer(current, slot.failure).map(Some);
        }
        let Some(setup) = self.setup.upgrade() else {
            return self
                .step_answer(current, Some(CloudFailure::Transport.into()))
                .map(Some);
        };
        let asked_at = if current.is_some() {
            IntegrationAs::Member
        } else {
            side
        };
        let asking = setup.step_token_asking(&self.boot_id, &self.run_id, &self.assignment_id);
        let answer = asking.grant_token(&provider.offering.provider, asked_at);
        self.ensure_active()?;
        match answer {
            Ok(issued) => {
                let files = self.files.held();
                self.ensure_active()?;
                let kind = TokenFile::Step(side);
                if let Some(held) = asking
                    .keep(&provider.offering, &issued, asked_at, kind)
                    .kept
                {
                    let failure = slot.failure.take();
                    let revision = slot.revision(held.side);
                    *revision += 1;
                    let _ = self.scheduled.send(Scheduled::Grant {
                        held: held.clone(),
                        kind,
                        revision: *revision,
                    });
                    slot.held = Some(held.clone());
                    drop(files);
                    return self
                        .step_answer(Some((held, issued.access_token)), failure)
                        .map(Some);
                }
                drop(files);
                return self.step_answer(current, None).map(Some);
            }
            Err(failure) => {
                slot.failure = Some(failure);
                if wait_for_cloud && current.is_none() && retryable_cloud_failure(failure) {
                    return Ok(None);
                }
            }
        }
        self.step_answer(current, slot.failure).map(Some)
    }

    /// The caller holds the provider's side slot, so a refresh or a second step
    /// for that slot cannot race a write of the key to the Codex home.
    fn step_answer(
        &self,
        token: Option<(HeldToken, GrantAccessToken)>,
        failure: Option<GrantTokenFailure>,
    ) -> io::Result<StepTokenAnswer> {
        let Some((held, token)) = token else {
            return Ok(StepTokenAnswer {
                failure,
                ..StepTokenAnswer::default()
            });
        };
        let service = held.offering.provider.cloud_id();
        let material = if Some(service) == key_service(IntegrationProvider::Codex)
            && matches!(held.issuer, Issuer::IntegrationToken(_))
        {
            // The file lock also serializes this write with assignment cleanup.
            let _files = self.files.held();
            self.ensure_active()?;
            let home = held.file.with_extension("codex");
            if let Err(error) = codex::install_key_home(&home, &token) {
                self.files.record_failure(
                    Some(service),
                    Some(&self.assignment_id),
                    Failure::io(Stage::Write, &error),
                );
                return Ok(StepTokenAnswer::default());
            }
            StepTokenMaterial::CodexHome(home)
        } else {
            StepTokenMaterial::Token(token)
        };
        Ok(StepTokenAnswer {
            token: Some((held, material)),
            failure,
            ..StepTokenAnswer::default()
        })
    }

    pub(super) fn resolve_secret(
        &self,
        key: &str,
        side: IntegrationAs,
    ) -> io::Result<StepSecretAnswer> {
        self.ensure_active()?;
        // The request also crosses a socket. Accept only a secret key before constructing a path.
        if key.len() > 64 || !is_environment_passthrough_name(key) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid step secret key",
            ));
        }
        let Some(setup) = self.setup.upgrade() else {
            return Ok(StepSecretAnswer {
                secret: None,
                failure: Some(CloudFailure::Transport.into()),
            });
        };
        let slots = Arc::clone(
            self.secrets
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .entry(key.to_owned())
                .or_default(),
        );
        let mut slot = slots[side_index(side)]
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        self.ensure_active()?;
        let asking = setup.step_token_asking(&self.boot_id, &self.run_id, &self.assignment_id);
        if let Some(held) = &slot.held
            && asking.now < held.expires_at
            && let Some(value) = read_token(&held.file)
        {
            return Ok(StepSecretAnswer {
                secret: Some((held.clone(), value)),
                failure: slot.failure,
            });
        }

        let answer = asking.secret(key, side);
        let files = self.files.held();
        self.ensure_active()?;
        match answer {
            Ok(issued) if issued.expires_at > asking.now => {
                if let Some(held) = self.keep_secret(&mut slot, side, &issued) {
                    let failure = slot.failure.take();
                    slot.revision += 1;
                    let _ = self.scheduled.send(Scheduled::Secret(SecretSchedule {
                        key: key.to_owned(),
                        side,
                        revision: slot.revision,
                        refresh_after: issued.refresh_after,
                        expires_at: held.expires_at,
                    }));
                    return Ok(StepSecretAnswer {
                        secret: Some((held, issued.value)),
                        failure,
                    });
                }
            }
            Ok(_) => slot.failure = Some(CloudFailure::InvalidResponse.into()),
            Err(failure) => slot.failure = Some(failure),
        }
        self.remove_secret(&mut slot);
        drop(files);
        Ok(StepSecretAnswer {
            secret: None,
            failure: slot.failure,
        })
    }

    fn keep_secret(
        &self,
        slot: &mut SecretSlot,
        side: IntegrationAs,
        issued: &IssuedSecret,
    ) -> Option<HeldSecret> {
        let directory = &self.files.directory;
        let file = directory
            .assignment(&self.assignment_id)?
            .join("step-secrets")
            .join(side_directory(side))
            .join(format!(
                "{}-{}.secret",
                issued.key,
                side_directory(concrete_side(issued.side))
            ));
        if let Err(error) =
            directory.write_credential_file(&file, issued.value.as_bytes(), ".step-secret.tmp")
        {
            self.files.record_failure(
                None,
                Some(&self.assignment_id),
                Failure::io(Stage::Write, &error),
            );
            return None;
        }
        if slot.held.as_ref().is_some_and(|old| old.file != file) {
            self.remove_secret(slot);
        }
        let held = HeldSecret {
            secret_id: issued.secret_id.clone(),
            side: issued.side,
            version: issued.version,
            file,
            expires_at: issued.expires_at,
        };
        slot.held = Some(held.clone());
        Some(held)
    }

    fn remove_secret(&self, slot: &mut SecretSlot) {
        if let Some(held) = slot.held.take()
            && let Err(error) = self.files.remove_at(&held.file)
        {
            self.files
                .record_removal_failure(None, Some(&self.assignment_id), &error);
        }
    }
}

/// The task that keeps an assignment's token files current; dropping it
/// stops it.
struct GrantTokenRefresh {
    task: tokio::task::JoinHandle<()>,
}

impl Drop for GrantTokenRefresh {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// `start` and the wait an answer named, never under `MINIMUM_WAIT`.
fn after(start: Instant, wait: Duration) -> Instant {
    start + wait.max(MINIMUM_WAIT)
}

#[derive(Clone)]
struct RefreshTiming {
    at: Instant,
    retry: Duration,
}

impl RefreshTiming {
    fn new(start: Instant, wait: Duration) -> Self {
        Self {
            at: after(start, wait),
            retry: MINIMUM_WAIT,
        }
    }

    fn advance<I, F>(&mut self, next: &Next<I, F>, answered_at: Instant) -> bool {
        match next {
            Next::Kept { wait, .. } | Next::Unchanged { wait, .. } => {
                self.at = after(answered_at, *wait);
                self.retry = MINIMUM_WAIT;
            }
            Next::Retry { .. } => self.retry(answered_at),
            Next::End { .. } => return false,
        }
        true
    }

    fn retry(&mut self, answered_at: Instant) {
        self.at = answered_at + self.retry;
        self.retry = self.retry.saturating_mul(2).min(MAXIMUM_RETRY);
    }
}

/// When the refresh task next asks for one provider's token, and what it
/// holds of it.
#[derive(Clone)]
struct GrantDue {
    offering: Offering,
    kind: TokenFile,
    revision: u64,
    asked_at: IntegrationAs,
    side: IssuedTokenSide,
    /// The file the admission kept the token in.
    file: PathBuf,
    /// The grant or installation the token
    /// the runner last kept was issued under.
    issuer: Issuer,
    /// The generation of the token the runner last kept.
    generation: u64,
    /// The expiry of the token in the file, as the last answer for it named
    /// it; `None` once it is removed.
    expires_at: Option<OffsetDateTime>,
    /// The state, issuer and generation the assignment last recorded of the
    /// provider: `ready` with the kept token when the task starts, then what
    /// each refresh recorded.
    recorded: Recorded,
    timing: RefreshTiming,
}

impl GrantDue {
    fn new(held: &HeldToken, start: Instant, kind: TokenFile, revision: u64) -> Self {
        Self {
            offering: held.offering.clone(),
            kind,
            revision,
            asked_at: held.asked_at,
            side: held.side,
            file: held.file.clone(),
            issuer: held.issuer.clone(),
            generation: held.generation,
            expires_at: Some(held.expires_at),
            recorded: Recorded {
                state: AgentLoginState::Ready,
                issuer: Some(held.issuer.clone()),
                generation: Some(held.generation),
            },
            timing: RefreshTiming::new(start, held.refresh_after),
        }
    }

    fn advance(&mut self, next: Next, answered_at: Instant) -> bool {
        let again = self.timing.advance(&next, answered_at);
        match next {
            Next::Kept {
                issuer,
                side,
                generation,
                expires_at,
                ..
            } => {
                self.issuer = issuer;
                self.side = side;
                self.generation = generation;
                self.expires_at = Some(expires_at);
            }
            Next::Unchanged { expires_at, .. } => {
                self.expires_at = Some(expires_at);
            }
            Next::Retry { removed, .. } => {
                if removed {
                    self.expires_at = None;
                }
            }
            Next::End { .. } => {}
        }
        again
    }
}

#[derive(Clone)]
struct SecretDue {
    key: String,
    side: IntegrationAs,
    revision: u64,
    expires_at: Option<OffsetDateTime>,
    timing: RefreshTiming,
}

impl SecretDue {
    fn new(schedule: SecretSchedule, now: Instant, utc_now: OffsetDateTime) -> Self {
        let mut due = Self {
            key: schedule.key,
            side: schedule.side,
            revision: schedule.revision,
            expires_at: Some(schedule.expires_at),
            timing: RefreshTiming::new(
                now,
                secret_refresh_wait(schedule.refresh_after, schedule.expires_at, utc_now),
            ),
        };
        due.cap_at_expiry(now, utc_now);
        due
    }

    fn advance(
        &mut self,
        next: Next<String, SecretFailure>,
        now: Instant,
        utc_now: OffsetDateTime,
    ) -> bool {
        match next {
            Next::Kept { expires_at, .. } | Next::Unchanged { expires_at, .. } => {
                self.expires_at = Some(expires_at)
            }
            Next::Retry { removed: true, .. } => self.expires_at = None,
            Next::Retry { removed: false, .. } | Next::End { .. } => {}
        }
        let again = self.timing.advance(&next, now);
        self.cap_at_expiry(now, utc_now);
        again
    }

    fn cap_at_expiry(&mut self, now: Instant, utc_now: OffsetDateTime) {
        if let Some(expires_at) = self.expires_at {
            self.timing.at = self.timing.at.min(now + time_until(expires_at, utc_now));
        }
    }
}

fn time_until(expires_at: OffsetDateTime, now: OffsetDateTime) -> Duration {
    Duration::try_from(expires_at - now).unwrap_or_default()
}

fn secret_refresh_wait(
    wait: Duration,
    expires_at: OffsetDateTime,
    now: OffsetDateTime,
) -> Duration {
    wait.min(time_until(expires_at, now))
}

#[derive(Clone)]
enum Due {
    Grant(GrantDue),
    Secret(SecretDue),
}

impl Due {
    fn scheduled(schedule: Scheduled, sleeper: &dyn Sleeper) -> Self {
        match schedule {
            Scheduled::Grant {
                held,
                kind,
                revision,
            } => Self::Grant(GrantDue::new(&held, sleeper.now(), kind, revision)),
            Scheduled::Secret(schedule) => {
                Self::Secret(SecretDue::new(schedule, sleeper.now(), sleeper.utc_now()))
            }
        }
    }

    fn timing(&mut self) -> &mut RefreshTiming {
        match self {
            Self::Grant(grant) => &mut grant.timing,
            Self::Secret(secret) => &mut secret.timing,
        }
    }

    fn at(&self) -> Instant {
        match self {
            Self::Grant(grant) => grant.timing.at,
            Self::Secret(secret) => secret.timing.at,
        }
    }

    fn same_slot(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Grant(left), Self::Grant(right)) => left.file == right.file,
            (Self::Secret(left), Self::Secret(right)) => {
                left.key == right.key && left.side == right.side
            }
            _ => false,
        }
    }

    fn refresh(
        &mut self,
        tokens: &StepTokens,
        sleeper: &dyn Sleeper,
        publish: Option<&PublishReadiness>,
    ) -> bool {
        match self {
            Self::Grant(due) => {
                let Some((next, recorded)) = tokens.refresh(due, sleeper.utc_now(), publish) else {
                    return false;
                };
                due.recorded = recorded;
                due.advance(next, sleeper.now())
            }
            Self::Secret(due) => {
                let Some(next) = tokens.refresh_secret(due, sleeper) else {
                    return false;
                };
                due.advance(next, sleeper.now(), sleeper.utc_now())
            }
        }
    }
}

/// One refresh of a provider's token, as the setup makes it.
pub(crate) struct RefreshStep {
    offering: Offering,
    kind: TokenFile,
    asked_at: IntegrationAs,
    side: IssuedTokenSide,
    /// The file the admission kept the token in.
    file: PathBuf,
    /// The grant or installation the token
    /// the runner last kept was issued under.
    issuer: Issuer,
    /// The generation of the token the runner last kept.
    generation: u64,
    /// Whether its file still holds that token.
    held: bool,
    /// Whether the token's expiry has passed, on the task's clock.
    expired: bool,
    /// The state, issuer and generation the task carries for the provider,
    /// which the refresh of a provider with no readiness entry compares
    /// against.
    recorded: Recorded,
}

/// The state, issuer and generation last recorded of a provider, which a
/// refresh compares its outcome against to tell whether to write a record
/// and, for one of the runner's three, its readiness entry: the three's
/// from the readiness document, and any other provider's as the refresh
/// task carries it for the assignment. A token issued under another
/// grant or installation, or one of
/// another kind, is a change, whatever its generation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Recorded {
    state: AgentLoginState,
    issuer: Option<Issuer>,
    generation: Option<u64>,
}

impl Recorded {
    /// What `grant` records; a provider never recorded is `not_delivered`.
    fn of(grant: Option<&GrantReadiness>) -> Self {
        let issued = grant.and_then(|grant| grant.issued.as_ref());
        Self {
            state: grant.map_or(AgentLoginState::NotDelivered, |grant| grant.state),
            issuer: issued.map(|issued| issued.issuer.clone()),
            generation: issued.map(|issued| issued.generation),
        }
    }

    /// What `outcome` records.
    fn outcome(outcome: &Settled) -> Self {
        Self {
            state: outcome.state,
            issuer: outcome.issued.as_ref().map(|issued| issued.issuer.clone()),
            generation: outcome.issued.as_ref().map(|issued| issued.generation),
        }
    }
}

/// What the refresh task does after a refresh.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum Next<I = Issuer, F = GrantTokenFailure> {
    /// A token of a newer generation or from a different issuer is in the file.
    /// Ask again after `wait`.
    Kept {
        issuer: I,
        side: IssuedTokenSide,
        generation: u64,
        expires_at: OffsetDateTime,
        wait: Duration,
    },
    /// The token in the file is the current one, which expires at
    /// `expires_at` as the answer names it: ask again after `wait`.
    Unchanged {
        expires_at: OffsetDateTime,
        wait: Duration,
    },
    /// Ask again after the next retry; `removed` when the file was removed,
    /// since its token had expired.
    Retry { removed: bool, failure: Option<F> },
    /// Ask no more for the provider: Cloud refused it, or the files are no
    /// longer the assignment's.
    End { failure: Option<F> },
}

impl StepTokens {
    async fn keep_current(
        self: Arc<Self>,
        mut due: Vec<Due>,
        mut scheduled: mpsc::UnboundedReceiver<Scheduled>,
        sleeper: Arc<dyn Sleeper>,
        publish: Option<PublishReadiness>,
    ) {
        loop {
            let next = due.iter().enumerate().min_by_key(|(_, due)| due.at());
            let index = if let Some((index, next)) = next {
                let wait = next.at().saturating_duration_since(sleeper.now());
                tokio::select! {
                    biased;
                    schedule = scheduled.recv() => {
                        let Some(schedule) = schedule else { return; };
                        let entry = Due::scheduled(schedule, sleeper.as_ref());
                        due.retain(|queued| !queued.same_slot(&entry));
                        due.push(entry);
                        continue;
                    }
                    () = async {
                        if !wait.is_zero() {
                            sleeper.sleep(wait).await;
                        }
                    } => index,
                }
            } else {
                let Some(schedule) = scheduled.recv().await else {
                    return;
                };
                due.push(Due::scheduled(schedule, sleeper.as_ref()));
                continue;
            };
            let mut entry = due.remove(index);
            let tokens = Arc::clone(&self);
            let clock = Arc::clone(&sleeper);
            let mut refresh_entry = entry.clone();
            let publish = publish.clone();
            let refreshed = tokio::task::spawn_blocking(move || {
                refresh_entry
                    .refresh(&tokens, clock.as_ref(), publish.as_ref())
                    .then_some(refresh_entry)
            })
            .await;
            match refreshed {
                Ok(Some(entry)) => due.push(entry),
                Ok(None) => {}
                Err(_) => {
                    entry.timing().retry(sleeper.now());
                    due.push(entry);
                }
            }
        }
    }

    fn refresh(
        &self,
        due: &GrantDue,
        utc_now: OffsetDateTime,
        publish: Option<&PublishReadiness>,
    ) -> Option<(Next, Recorded)> {
        self.ensure_active().ok()?;
        let setup = self.setup.upgrade()?;
        let provider = self.provider(due.offering.provider.cloud_id())?;
        let side = match due.kind {
            TokenFile::Admission => IntegrationAs::Any,
            TokenFile::Step(side) => side,
        };
        let mut slot = provider.slots[side_index(side)]
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let asked_at = match due.kind {
            TokenFile::Admission => slot.admission_side.map_or(due.asked_at, concrete_side),
            TokenFile::Step(_) if *slot.revision(due.side) != due.revision => return None,
            TokenFile::Step(_) => concrete_side(due.side),
        };
        let step = RefreshStep {
            offering: due.offering.clone(),
            kind: due.kind,
            asked_at,
            side: due.side,
            file: due.file.clone(),
            issuer: due.issuer.clone(),
            generation: due.generation,
            held: due.expires_at.is_some(),
            expired: due
                .expires_at
                .is_some_and(|expires_at| utc_now >= expires_at),
            recorded: due.recorded.clone(),
        };
        let (next, recorded, document) = match due.kind {
            TokenFile::Admission => {
                setup.refresh_grant_token(&self.boot_id, &self.run_id, &self.assignment_id, &step)
            }
            TokenFile::Step(_) => {
                let asking =
                    setup.step_token_asking(&self.boot_id, &self.run_id, &self.assignment_id);
                let (next, recorded, _) = asking.refresh(&step, None);
                (next, recorded, None)
            }
        };
        if let (Some(document), Some(publish)) = (document, publish) {
            publish(&document);
        }
        if let Some(held) = slot.held.as_mut().filter(|held| held.file == due.file) {
            match &next {
                Next::Kept {
                    issuer,
                    side,
                    generation,
                    expires_at,
                    wait,
                } => {
                    held.issuer = issuer.clone();
                    held.side = *side;
                    held.generation = *generation;
                    held.expires_at = *expires_at;
                    held.refresh_after = *wait;
                    slot.failure = None;
                }
                Next::Unchanged { .. } => slot.failure = None,
                Next::Retry { failure, .. } => slot.failure = *failure,
                Next::End { failure } => {
                    slot.failure = *failure;
                    slot.held = None;
                }
            }
        }
        Some((next, recorded))
    }

    fn refresh_secret(
        &self,
        due: &SecretDue,
        clock: &dyn Sleeper,
    ) -> Option<Next<String, SecretFailure>> {
        self.ensure_active().ok()?;
        let setup = self.setup.upgrade()?;
        let slots = Arc::clone(
            self.secrets
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get(&due.key)?,
        );
        let mut slot = slots[side_index(due.side)]
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if slot.revision != due.revision || self.ensure_active().is_err() {
            return None;
        }
        if slot
            .held
            .as_ref()
            .is_some_and(|held| clock.utc_now() >= held.expires_at)
        {
            let _files = self.files.held();
            self.ensure_active().ok()?;
            self.remove_secret(&mut slot);
        }
        let asking = setup.step_token_asking(&self.boot_id, &self.run_id, &self.assignment_id);
        let answer = asking.secret(&due.key, due.side);
        let utc_now = clock.utc_now();
        let answer = answer.and_then(|issued| {
            if issued.expires_at > utc_now {
                Ok(issued)
            } else {
                Err(CloudFailure::InvalidResponse.into())
            }
        });
        let _files = self.files.held();
        self.ensure_active().ok()?;
        let retry = |slot: &mut SecretSlot, failure: Option<SecretFailure>| {
            let expired = slot
                .held
                .as_ref()
                .is_some_and(|held| utc_now >= held.expires_at);
            if expired {
                self.remove_secret(slot);
            }
            slot.failure = failure;
            Next::Retry {
                removed: slot.held.is_none(),
                failure,
            }
        };
        match answer {
            Ok(issued) => {
                let wait = secret_refresh_wait(issued.refresh_after, issued.expires_at, utc_now);
                slot.failure = None;
                if let Some(held) = slot.held.as_mut()
                    && held.secret_id == issued.secret_id
                    && held.side == issued.side
                    && held.version >= issued.version
                    && directory::holds_file(&held.file)
                {
                    held.expires_at = issued.expires_at;
                    return Some(Next::Unchanged {
                        expires_at: held.expires_at,
                        wait,
                    });
                }
                if let Some(held) = self.keep_secret(&mut slot, due.side, &issued) {
                    return Some(Next::Kept {
                        issuer: held.secret_id,
                        side: held.side,
                        generation: held.version,
                        expires_at: held.expires_at,
                        wait,
                    });
                }
                Some(retry(&mut slot, None))
            }
            Err(failure) => {
                self.record_secret_failure(failure);
                if matches!(
                    failure,
                    SecretFailure::Cloud(_)
                        | SecretFailure::Refused {
                            reason: SecretRefusal::AssignmentNotCurrent
                                | SecretRefusal::Unavailable,
                            ..
                        }
                ) {
                    Some(retry(&mut slot, Some(failure)))
                } else {
                    self.remove_secret(&mut slot);
                    slot.failure = Some(failure);
                    Some(Next::End {
                        failure: Some(failure),
                    })
                }
            }
        }
    }

    pub(super) fn record_secret_failure(&self, failure: SecretFailure) {
        let cause = match failure {
            SecretFailure::Cloud(failure) => failure.cause(),
            SecretFailure::Refused {
                reason: SecretRefusal::AssignmentNotCurrent | SecretRefusal::Unavailable,
                ..
            } => FailureCause::HttpStatus(ASSIGNMENT_NOT_CURRENT_STATUS),
            _ => return,
        };
        self.files.record_failure(
            None,
            Some(&self.assignment_id),
            Failure {
                stage: Stage::Issue,
                cause,
            },
        );
    }
}

impl std::fmt::Debug for AssignmentGrantTokens {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AssignmentGrantTokens")
            .field("run_id", &self.run_id)
            .field("assignment_id", &self.assignment_id)
            .field("held", &self.held)
            .field("credential_providers", &self.credential_providers)
            .field("refreshing", &self.refresh.is_some())
            .finish_non_exhaustive()
    }
}

impl Drop for AssignmentGrantTokens {
    fn drop(&mut self) {
        // The task asks no more once the hold is gone; a refresh already
        // on the blocking pool writes nothing once the files are released.
        if let Some(tokens) = &self.step_tokens {
            tokens.status.send_replace(HoldStatus::Ended);
        }
        drop(self.refresh.take());
        if let Some(reporter) = self.reporter.take() {
            reporter.abort();
        }
        let files = Arc::clone(&self.files);
        let setup = Weak::clone(&self.setup);
        let publish = self.publish.take();
        let assignment_id = std::mem::take(&mut self.assignment_id);
        // The files are released first, so a refresh still waiting for the
        // pass lock writes nothing after the end is marked.
        let release = move || {
            let setup = setup.upgrade();
            if let Some(setup) = &setup {
                setup.holds.clear(&assignment_id, None);
            }
            files.release(&assignment_id);
            let ended = setup.and_then(|setup| setup.mark_grants_ended(&assignment_id));
            if let (Some(document), Some(publish)) = (ended, publish) {
                publish(&document);
            }
        };
        // Removing a file, syncing its directory and writing the readiness
        // document block, so on a runtime they run on the runtime's
        // blocking pool (`cli/AGENTS.md`).
        match tokio::runtime::Handle::try_current() {
            Ok(runtime) => drop(runtime.spawn_blocking(release)),
            Err(_) => release(),
        }
    }
}

/// `environment` with the grant tokens of `tokens` offered in it: for each token the admission kept and can read back, the
/// token as its file holds it under the first of the two names the hold
/// carries for it and the file's path under the second, the runner's own
/// for its three and the checked names of Cloud's list for any other
/// provider. The held token replaces any existing values under those
/// names. Every other name stays as `environment` has it.
pub(crate) fn offer(
    environment: &EnvironmentSnapshot,
    tokens: Option<&AssignmentGrantTokens>,
) -> EnvironmentSnapshot {
    let mut variables = environment.variables().clone();
    for held in tokens.map_or(&[][..], |tokens| tokens.held.as_slice()) {
        let Some(token) = read_token(&held.file) else {
            continue;
        };
        variables.extend(held.environment(&token));
    }
    EnvironmentSnapshot::new(variables)
}

/// The token in the file at `path` (`directory::read_token`); `None` when
/// there is none, or the file is not a private one holding a single token of
/// its form.
fn read_token(path: &Path) -> Option<GrantAccessToken> {
    directory::read_token(path).and_then(|bytes| GrantAccessToken::new(&bytes))
}

/// What an admission or a refresh asks Cloud with and keeps its tokens in.
pub(crate) struct Asking<'a> {
    pub(crate) cloud: &'a dyn AgentLoginCloud,
    pub(crate) files: &'a Arc<TokenFiles>,
    pub(crate) boot_id: &'a str,
    /// The run of the assignment, which each entry records.
    pub(crate) run_id: &'a str,
    pub(crate) assignment_id: &'a str,
    pub(crate) now: OffsetDateTime,
}

/// Which providers an admission asks Cloud for the token of, by Cloud's
/// list of the assignment's providers.
enum Listed {
    /// Cloud has no list: each of the runner's three is asked for, as
    /// before it, and no other provider.
    NoRoute,
    Named {
        /// The runner's three the list names by Cloud's id; the others are
        /// not authorized.
        runner: Vec<AgentLoginProvider>,
        /// Each other provider the list names, in its order, as the runner
        /// checked the names its entry gives.
        configured: Vec<Configured>,
    },
}

impl Listed {
    fn names(&self, provider: AgentLoginProvider) -> bool {
        match self {
            Self::NoRoute => true,
            Self::Named { runner, .. } => runner.contains(&provider),
        }
    }

    fn configured(&self) -> &[Configured] {
        match self {
            Self::NoRoute => &[],
            Self::Named { configured, .. } => configured,
        }
    }
}

/// A provider other than the runner's three that Cloud lists, as the runner checked the two names its entry gives
/// (`usable_names`).
enum Configured {
    /// Its token may be offered under both names.
    Checked(Offering),
    /// A name may not carry its token, so the provider is asked for nothing.
    Refused(GrantProvider),
}

impl Configured {
    /// The entry of `listed`, as `provider`, checked against the names of
    /// each configured entry before it, `earlier`, which it then joins.
    fn check<'l>(
        listed: &'l ListedProvider,
        provider: GrantProvider,
        earlier: &mut Vec<&'l str>,
    ) -> Self {
        let usable = usable_names(&listed.token, &listed.token_file, earlier);
        earlier.extend([listed.token.as_str(), listed.token_file.as_str()]);
        if usable {
            Self::Checked(Offering {
                provider,
                variable: listed.token.clone(),
                file_variable: listed.token_file.clone(),
            })
        } else {
            Self::Refused(provider)
        }
    }
}

/// What a list answered that the admission uses: its entries, none for a
/// Cloud without the route, or the failure of a list Cloud did not answer
/// usefully, `assignment_not_current` as Cloud's 409 as the token route's
/// is.
fn listed_entries(
    answer: &Result<Vec<ListedProvider>, GrantProvidersFailure>,
) -> Result<Option<&[ListedProvider]>, CloudFailure> {
    match answer {
        Ok(providers) => Ok(Some(providers)),
        Err(GrantProvidersFailure::NoRoute) => Ok(None),
        Err(GrantProvidersFailure::AssignmentNotCurrent) => {
            Err(CloudFailure::Status(ASSIGNMENT_NOT_CURRENT_STATUS))
        }
        Err(GrantProvidersFailure::Cloud(failure)) => Err(*failure),
    }
}

/// The outcome of a request for one provider, before it is recorded: the
/// state and the token issued that the readiness entry of one of the
/// runner's three records, and the record of any provider names.
struct Settled {
    provider: GrantProvider,
    state: AgentLoginState,
    issued: Option<IssuedGrant>,
    failure: Option<Failure>,
    /// The token kept in its file.
    kept: Option<HeldToken>,
}

impl Asking<'_> {
    fn secret(&self, key: &str, side: IntegrationAs) -> Result<IssuedSecret, SecretFailure> {
        self.cloud.secret(&SecretRequest {
            boot_id: self.boot_id.to_owned(),
            assignment_id: self.assignment_id.to_owned(),
            key: key.to_owned(),
            side,
        })
    }

    /// Registers the assignment and clears its token directory. Outside `host`, asks for
    /// the token of each listed OAuth provider and keeps usable answers in private files.
    /// In `cloud`, also asks for the provider table so admission can block its names or
    /// decline the assignment when it has no table it can trust. The hold retains whether
    /// Cloud answered the OAuth list and the state each request settled in.
    /// Records the runner's three OAuth providers in `document` and logs changed states
    /// and failures. If the directory cannot be cleared, requests no token and records
    /// the removal failure. In `host`, asks Cloud for neither a list nor a token.
    pub(crate) fn admit(
        &self,
        setup: Weak<AgentLoginSetup>,
        mode: Option<CredentialMode>,
        service: &ServiceEnvironment,
        previous: Option<&ReadinessDocument>,
        document: &mut ReadinessDocument,
    ) -> AssignmentGrantTokens {
        // The hold is made before the assignment is registered, so whatever
        // stops the admission, a panic included, releases it.
        let mut tokens = AssignmentGrantTokens {
            files: Arc::clone(self.files),
            setup,
            run_id: self.run_id.to_owned(),
            assignment_id: self.assignment_id.to_owned(),
            held: Vec::new(),
            step_tokens: None,
            credential_providers: None,
            refresh: None,
            reporter: None,
            publish: None,
        };
        let uncleared = self.files.admit(self.assignment_id);
        match mode {
            Some(CredentialMode::Host) => {
                if let Some(failure) = uncleared {
                    self.files
                        .record_failure(None, Some(self.assignment_id), failure);
                }
                let settled: Vec<Settled> = brokered_providers()
                    .filter_map(Offering::runner)
                    .map(|offering| self.settled(&offering.provider, AgentLoginState::NotDelivered))
                    .collect();
                self.record_admitted(&settled, mode, service, &tokens, previous, document);
                return tokens;
            }
            None | Some(CredentialMode::Cloud) => {}
        }
        let (providers, credential_providers) = self.lists(mode == Some(CredentialMode::Cloud));
        tokens.credential_providers = credential_providers;
        let listed = Self::list(&providers);
        let configured = listed.as_ref().map_or(&[][..], Listed::configured);
        let asked: Vec<Offering> = brokered_providers()
            .filter(|&provider| listed.as_ref().is_ok_and(|listed| listed.names(provider)))
            .filter_map(Offering::runner)
            .chain(configured.iter().filter_map(|entry| match entry {
                Configured::Checked(offering) => Some(offering.clone()),
                Configured::Refused(_) => None,
            }))
            .filter(|_| uncleared.is_none())
            .collect();
        let answers = self.ask(&asked);
        // What its directory held could not be cleared: each provider it
        // would have asked for fails to be kept.
        let answer = |offering: &Offering| match (
            uncleared,
            answers
                .iter()
                .find(|(asked, _)| **asked == offering.provider),
        ) {
            (Some(failure), _) => self.failed_write(&offering.provider, failure),
            (None, Some((_, answer))) => {
                self.settle(offering, answer, IntegrationAs::Any, TokenFile::Admission)
            }
            (None, None) => {
                self.unavailable(&offering.provider, Stage::Issue, CloudFailure::Transport)
            }
        };
        let mut settled: Vec<Settled> = Vec::new();
        {
            let _held = self.files.held();
            for offering in brokered_providers().filter_map(Offering::runner) {
                let provider = &offering.provider;
                let outcome = match provider.agent_login_provider() {
                    Some(own) => match &listed {
                        Err(failure) => self.unavailable(provider, Stage::List, *failure),
                        Ok(listed) if !listed.names(own) => {
                            self.settled(provider, AgentLoginState::NotAuthorized)
                        }
                        Ok(_) => answer(&offering),
                    },
                    None => continue,
                };
                settled.push(outcome);
            }
            for entry in configured {
                let outcome = match entry {
                    Configured::Refused(provider) => {
                        self.unavailable(provider, Stage::List, CloudFailure::InvalidResponse)
                    }
                    Configured::Checked(offering) => answer(offering),
                };
                settled.push(outcome);
            }
        }
        tokens.held = settled
            .iter_mut()
            .filter_map(|outcome| outcome.kept.take())
            .collect();
        // A coding agent key is requested only for a step's declared requirement.
        let mut step_offerings = asked;
        if uncleared.is_none() {
            step_offerings.extend(AGENT_KEY_SERVICES.into_iter().filter_map(
                |(_, id, variable, file_variable)| {
                    Some(Offering {
                        provider: GrantProvider::token_service(id)?,
                        variable: variable.to_owned(),
                        file_variable: file_variable.to_owned(),
                    })
                },
            ));
        }
        tokens.step_tokens = Some(Arc::new(StepTokens::new(
            self,
            tokens.setup.clone(),
            step_offerings,
            &tokens.held,
        )));
        self.record_admitted(&settled, mode, service, &tokens, previous, document);
        tokens
    }

    /// Records each of `settled` for the admission: the entry of one of the
    /// runner's three in `document`, with its source as `credential_source`
    /// settles it under `mode` from what `tokens` keeps, and the record of a
    /// changed state or a failure against what `previous` recorded.
    fn record_admitted(
        &self,
        settled: &[Settled],
        mode: Option<CredentialMode>,
        service: &ServiceEnvironment,
        tokens: &AssignmentGrantTokens,
        previous: Option<&ReadinessDocument>,
        document: &mut ReadinessDocument,
    ) {
        for outcome in settled {
            match outcome.provider.agent_login_provider() {
                Some(provider) => {
                    let mut entry = self.entry(provider, outcome);
                    entry.source = credential_source(provider, mode, service, Some(tokens));
                    let recorded = previous.and_then(|document| document.grant(provider));
                    self.record(Phase::Admission, &Recorded::of(recorded), outcome);
                    document.record_grant(entry);
                }
                // A provider other than the three has no entry in the
                // document and no source: what it was issued is its record
                // alone, its state compared against `not_delivered` at each
                // admission.
                None => self.record(Phase::Admission, &Recorded::of(None), outcome),
            }
        }
    }

    /// Asks Cloud again for the token `step` names, for the assignment whose files
    /// these are: keeps a token of a newer generation, or one issued under another
    /// grant or installation whatever its generation,
    /// in place of the held one, at the same path in one step; answers the expiry an
    /// answer for the held token names, which the task holds for the file from then
    /// on; leaves the file as it is when Cloud did not answer usefully, unless the
    /// held token has expired, when it removes it, and removes it at a refusal.
    /// Writes one record per changed state, grant, generation or failure, against
    /// the provider's entry as `previous` recorded it for one of the runner's three,
    /// and against what the task carries in `step` for any other provider. Records
    /// the entry of one of the three in `document` when its state, grant or
    /// generation changed; any other provider has no entry, so its refresh changes
    /// no document. Answers what the task does next, the state, grant and generation
    /// now recorded for it to carry on, and whether it changed `document`. `entries`
    /// is `None` while the entries are another admission's: the refresh then
    /// compares against what the task carries, as any other provider's does, and
    /// records no entry. It asks nothing, and changes nothing, once the runner no
    /// longer holds the assignment.
    pub(crate) fn refresh(
        &self,
        step: &RefreshStep,
        entries: Option<(Option<&ReadinessDocument>, &mut ReadinessDocument)>,
    ) -> (Next, Recorded, bool) {
        let offering = &step.offering;
        let provider = &offering.provider;
        if !self.files.holds(self.assignment_id) {
            return (Next::End { failure: None }, step.recorded.clone(), false);
        }
        let answer = self.grant_token(provider, step.asked_at);
        let held = self.files.held();
        if !held.contains(self.assignment_id) {
            return (Next::End { failure: None }, step.recorded.clone(), false);
        }
        let (outcome, next) = match &answer {
            // The token in the file is still the current one: issued under
            // the issuer it was, of its kind, at no newer generation.
            Ok(issued)
                if step.held
                    && issued.side == step.side
                    && issued.issuer == step.issuer
                    && issued.generation <= step.generation =>
            {
                (
                    self.ready(provider, issued),
                    Next::Unchanged {
                        expires_at: issued.expires_at,
                        wait: issued.refresh_after,
                    },
                )
            }
            Ok(issued) => {
                let outcome = self.keep(offering, issued, step.asked_at, step.kind);
                let next = match &outcome.kept {
                    Some(kept) => Next::Kept {
                        issuer: kept.issuer.clone(),
                        side: kept.side,
                        generation: kept.generation,
                        expires_at: kept.expires_at,
                        wait: kept.refresh_after,
                    },
                    // A failed write leaves the earlier file in place.
                    None => Next::Retry {
                        removed: false,
                        failure: None,
                    },
                };
                (outcome, next)
            }
            Err(failure)
                if matches!(failure, GrantTokenFailure::Cloud(_))
                    || failure.refusal() == Some(GrantTokenRefusal::AssignmentNotCurrent) =>
            {
                let outcome = self.settle(offering, &answer, step.asked_at, step.kind);
                let removed =
                    step.held && step.expired && self.remove(provider, &step.file, step.kind);
                (
                    outcome,
                    Next::Retry {
                        removed,
                        failure: Some(*failure),
                    },
                )
            }
            Err(failure) => {
                let outcome = self.settle(offering, &answer, step.asked_at, step.kind);
                self.remove(provider, &step.file, step.kind);
                (
                    outcome,
                    Next::End {
                        failure: Some(*failure),
                    },
                )
            }
        };
        drop(held);
        if let TokenFile::Step(_) = step.kind {
            return (next, Recorded::outcome(&outcome), false);
        }
        let entry = match (provider.agent_login_provider(), entries) {
            (Some(own), Some((previous, document))) => Some((
                own,
                previous.and_then(|document| document.grant(own)),
                document,
            )),
            (Some(_) | None, _) => None,
        };
        let recorded = entry.as_ref().map_or_else(
            || step.recorded.clone(),
            |(_, grant, _)| Recorded::of(*grant),
        );
        self.record(Phase::Refresh, &recorded, &outcome);
        let now = Recorded::outcome(&outcome);
        let changed = match entry {
            Some((own, grant, document)) if now != recorded => {
                // The source is the one the admission settled for the
                // run: a refresh changes the file, never the offer.
                let mut entry = self.entry(own, &outcome);
                entry.source = grant
                    .filter(|grant| grant.run_id.as_deref() == Some(self.run_id))
                    .and_then(|grant| grant.source);
                document.record_grant(entry);
                true
            }
            Some(_) | None => false,
        };
        (next, now, changed)
    }

    /// Removes the provider's token file at `file`, which the caller holds
    /// the files' lock for, recording a failure; answers whether it is
    /// gone.
    fn remove(&self, provider: &GrantProvider, file: &Path, kind: TokenFile) -> bool {
        match self.files.remove_at(file) {
            Ok(()) => true,
            Err(error) => {
                if kind == TokenFile::Admission {
                    self.files.record_removal_failure(
                        Some(record_name(provider)),
                        Some(self.assignment_id),
                        &error,
                    );
                }
                false
            }
        }
    }

    /// Reads the assignment's OAuth providers and, in `cloud`, the provider table.
    /// The lists run in parallel when the table thread can start.
    fn lists(&self, named: bool) -> Lists {
        let request = &GrantProvidersRequest {
            boot_id: self.boot_id.to_owned(),
            assignment_id: self.assignment_id.to_owned(),
        };
        std::thread::scope(|scope| {
            let names = named.then(|| {
                std::thread::Builder::new()
                    .name("useful-credential-providers".to_owned())
                    .spawn_scoped(scope, || self.cloud.credential_providers(request))
            });
            let providers = self.cloud.grant_providers(request);
            let names = names.map(|spawned| match spawned {
                Ok(thread) => thread
                    .join()
                    .unwrap_or(Err(GrantProvidersFailure::Cloud(CloudFailure::Transport))),
                Err(_) => self.cloud.credential_providers(request),
            });
            (providers, names)
        })
    }

    /// Cloud's list of the assignment's providers as it answered it: the
    /// runner's three it names, and each other provider it names with the
    /// names its entry gives, checked in list order. A list Cloud did not
    /// answer usefully is its failure.
    fn list(
        answer: &Result<Vec<ListedProvider>, GrantProvidersFailure>,
    ) -> Result<Listed, CloudFailure> {
        let Some(providers) = listed_entries(answer)? else {
            return Ok(Listed::NoRoute);
        };
        let mut runner = Vec::new();
        let mut configured = Vec::new();
        let mut earlier = Vec::new();
        for listed in providers {
            let Some(provider) = GrantProvider::listed(&listed.provider) else {
                continue;
            };
            if let Some(own) = provider.agent_login_provider() {
                runner.push(own);
                continue;
            }
            configured.push(Configured::check(listed, provider, &mut earlier));
        }
        Ok(Listed::Named { runner, configured })
    }

    /// The offering Cloud names at the step, checked in the same list order as admission.
    fn listed_offering(&self, id: &str) -> Result<Offering, GrantTokenFailure> {
        let answer = self.cloud.credential_providers(&GrantProvidersRequest {
            boot_id: self.boot_id.to_owned(),
            assignment_id: self.assignment_id.to_owned(),
        });
        Self::list(&answer)?
            .configured()
            .iter()
            .find_map(|entry| match entry {
                Configured::Checked(offering) if offering.provider.cloud_id() == id => {
                    Some(offering.clone())
                }
                _ => None,
            })
            .ok_or(GrantTokenFailure::Refused(
                GrantTokenRefusal::ProviderUnavailable,
            ))
    }

    /// Cloud's answer for the provider's token.
    fn grant_token(
        &self,
        provider: &GrantProvider,
        side: IntegrationAs,
    ) -> Result<IssuedToken, GrantTokenFailure> {
        self.cloud.grant_token(&GrantTokenRequest {
            boot_id: self.boot_id.to_owned(),
            assignment_id: self.assignment_id.to_owned(),
            provider: provider.clone(),
            side,
        })
    }

    /// Cloud's answer for each of `providers`, each request on a thread of
    /// its own, or on this one when no thread can be started.
    fn ask<'p>(
        &self,
        offerings: &'p [Offering],
    ) -> Vec<(&'p GrantProvider, Result<IssuedToken, GrantTokenFailure>)> {
        std::thread::scope(|scope| {
            let started: Vec<_> = offerings
                .iter()
                .map(|offering| {
                    let provider = &offering.provider;
                    let spawned = std::thread::Builder::new()
                        .name("useful-grant-token".to_owned())
                        .spawn_scoped(scope, move || {
                            self.grant_token(provider, IntegrationAs::Any)
                        });
                    (provider, spawned)
                })
                .collect();
            started
                .into_iter()
                .map(|(provider, spawned)| {
                    let answer = match spawned {
                        // A request whose thread panicked got no answer.
                        Ok(thread) => thread
                            .join()
                            .unwrap_or(Err(GrantTokenFailure::Cloud(CloudFailure::Transport))),
                        Err(_) => self.grant_token(provider, IntegrationAs::Any),
                    };
                    (provider, answer)
                })
                .collect()
        })
    }

    /// The provider's outcome from Cloud's answer; the caller holds the
    /// files' lock.
    fn settle(
        &self,
        offering: &Offering,
        answer: &Result<IssuedToken, GrantTokenFailure>,
        asked_at: IntegrationAs,
        kind: TokenFile,
    ) -> Settled {
        let provider = &offering.provider;
        let refusal = match answer {
            Ok(issued) => return self.keep(offering, issued, asked_at, kind),
            Err(GrantTokenFailure::Cloud(failure)) => {
                return self.unavailable(provider, Stage::Issue, *failure);
            }
            Err(failure) => failure.refusal(),
        };
        let state = match refusal {
            // Cloud answered, but not for an assignment it counts as this
            // runner's: nothing about the grant has changed, and the request
            // failed with Cloud's 409 as any other status fails it.
            Some(GrantTokenRefusal::AssignmentNotCurrent) => {
                return self.unavailable(
                    provider,
                    Stage::Issue,
                    CloudFailure::Status(ASSIGNMENT_NOT_CURRENT_STATUS),
                );
            }
            None | Some(GrantTokenRefusal::Unauthorized | GrantTokenRefusal::NoMember) => {
                AgentLoginState::NotAuthorized
            }
            Some(GrantTokenRefusal::Revoked) => AgentLoginState::Revoked,
            Some(GrantTokenRefusal::NeedsAttention) => AgentLoginState::NeedsAttention,
            Some(GrantTokenRefusal::ProviderUnavailable) => AgentLoginState::UnsupportedTarget,
        };
        self.settled(provider, state)
    }

    /// The provider `ready` with `issued`, which its file already holds.
    fn ready(&self, provider: &GrantProvider, issued: &IssuedToken) -> Settled {
        Settled {
            issued: Some(IssuedGrant {
                issuer: issued.issuer.clone(),
                generation: issued.generation,
                expires_at: issued.expires_at,
            }),
            ..self.settled(provider, AgentLoginState::Ready)
        }
    }

    /// Keeps `issued` in the provider's file in the assignment's directory,
    /// mode `0600`, in one step: the runner's own file for its three, and a
    /// file of its own in `grant-tokens` for any other provider. Each
    /// directory on the way, the agent-login directory, `assignments`, the
    /// assignment's and its `grant-tokens`, is made a private one first.
    fn keep(
        &self,
        offering: &Offering,
        issued: &IssuedToken,
        asked_at: IntegrationAs,
        kind: TokenFile,
    ) -> Settled {
        let provider = &offering.provider;
        let directory = &self.files.directory;
        let file = match kind {
            TokenFile::Admission => match provider.agent_login_provider() {
                Some(own) => directory.grant_token(self.assignment_id, own),
                None => directory.configured_grant_token(self.assignment_id, provider.cloud_id()),
            },
            TokenFile::Step(side) => directory.assignment(self.assignment_id).map(|assignment| {
                let path = assignment
                    .join("step-credentials")
                    .join(side_directory(side))
                    .join(format!(
                        "{}-{}.token",
                        provider.cloud_id(),
                        side_directory(concrete_side(issued.side))
                    ));
                (path, ".step-credential.tmp")
            }),
        };
        let Some((path, temporary_prefix)) = file else {
            return self.failed_write(
                provider,
                Failure {
                    stage: Stage::Write,
                    cause: FailureCause::Io(io::ErrorKind::InvalidInput),
                },
            );
        };
        let written = directory.write_credential_file(
            &path,
            issued.access_token.as_bytes(),
            temporary_prefix,
        );
        match written {
            Ok(()) => Settled {
                kept: Some(HeldToken {
                    offering: offering.clone(),
                    asked_at,
                    side: issued.side,
                    issuer: issued.issuer.clone(),
                    file: path,
                    generation: issued.generation,
                    expires_at: issued.expires_at,
                    refresh_after: issued.refresh_after,
                }),
                ..self.ready(provider, issued)
            },
            Err(error) => self.failed_write(provider, Failure::io(Stage::Write, &error)),
        }
    }

    /// A provider whose token the runner could not keep, or for which what
    /// was at its assignment's directory could not be removed.
    fn failed_write(&self, provider: &GrantProvider, failure: Failure) -> Settled {
        Settled {
            failure: Some(failure),
            ..self.settled(provider, AgentLoginState::InstallFailed)
        }
    }

    /// A request of `stage` Cloud did not answer usefully.
    fn unavailable(
        &self,
        provider: &GrantProvider,
        stage: Stage,
        failure: CloudFailure,
    ) -> Settled {
        Settled {
            failure: Some(Failure {
                stage,
                cause: failure.cause(),
            }),
            ..self.settled(provider, AgentLoginState::CloudUnavailable)
        }
    }

    /// The provider in `state` with no token.
    fn settled(&self, provider: &GrantProvider, state: AgentLoginState) -> Settled {
        Settled {
            provider: provider.clone(),
            state,
            issued: None,
            failure: None,
            kept: None,
        }
    }

    /// The readiness entry of `provider`, one of the runner's three, that
    /// `outcome` records: checked now, for the run and not ended.
    fn entry(&self, provider: AgentLoginProvider, outcome: &Settled) -> GrantReadiness {
        GrantReadiness {
            provider,
            state: outcome.state,
            checked_at: Some(self.now),
            issued: outcome.issued.clone(),
            run_id: Some(self.run_id.to_owned()),
            ended_at: None,
            source: None,
        }
    }

    /// Writes the provider's record of `phase` when its state, grant or
    /// generation changed from `previous`, or a step failed; none otherwise.
    /// The record names the provider as `record_name` does, never a name it
    /// is offered under, a path or a token.
    fn record(&self, phase: Phase, previous: &Recorded, outcome: &Settled) {
        if *previous == Recorded::outcome(outcome) && outcome.failure.is_none() {
            return;
        }
        let mut attributes = vec![
            KeyValue::new(
                attribute::GRANT_TOKEN_PROVIDER,
                record_name(&outcome.provider).to_owned(),
            ),
            KeyValue::new(attribute::GRANT_TOKEN_PHASE, phase.as_str()),
            KeyValue::new(attribute::GRANT_TOKEN_STATE, outcome.state.as_str()),
            KeyValue::new(attribute::ASSIGNMENT_ID, self.assignment_id.to_owned()),
        ];
        attributes.extend(Recorded::outcome(outcome).generation.map(|generation| {
            KeyValue::new(
                attribute::GRANT_TOKEN_GENERATION,
                telemetry::integer(generation),
            )
        }));
        attributes.extend(outcome.failure.into_iter().flat_map(failure_attributes));
        self.files
            .recorder
            .start(GRANT_TOKEN_EVENT, attributes)
            .finish(if outcome.failure.is_some() {
                Outcome::Failure
            } else {
                Outcome::Success
            });
    }
}

/// A failure's stage, closed cause and Cloud's HTTP status when the cause
/// is one; never a path, a message or a token.
fn failure_attributes(failure: Failure) -> Vec<KeyValue> {
    let mut attributes = vec![
        KeyValue::new(attribute::GRANT_TOKEN_FAILURE_STAGE, failure.stage.as_str()),
        KeyValue::new(attribute::GRANT_TOKEN_FAILURE_CAUSE, failure.cause.as_str()),
    ];
    if let FailureCause::HttpStatus(status) = failure.cause {
        attributes.push(KeyValue::new(
            attribute::GRANT_TOKEN_HTTP_STATUS,
            i64::from(status),
        ));
    }
    attributes
}

#[cfg(test)]
pub(super) mod tests;
