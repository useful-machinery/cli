//! Serialized sign-in exchanges and reconciliation of the sessions they name.

mod directories;
mod program;
mod session;
#[cfg(test)]
mod tests;
mod wire;

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};

use futures_util::stream::{self, StreamExt as _, TryStreamExt as _};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use tokio::runtime::Handle;
use tokio::sync::watch;
use useful_execution::{CredentialWaitReason, StepCredentialOutcome};

use super::cloud::{AgentLoginCloud, CloudFailure};
use super::directory::LoginDirectory;
use super::hold::{LoginHold, LoginHolds};
use crate::control_protocol::{AgentLoginUse, CredentialMode, MAXIMUM_SIGN_INS, SignInReadiness};
use crate::telemetry::Recorder;

use directories::SignInDirectories;
use program::LoginStatus;
use session::{CompletedSession, SessionDriver};
use wire::SessionProgress;

pub(crate) use program::SignInProgram;
pub(super) use wire::valid_generation;
pub(crate) use wire::{SignInAnswer, SignInReport};

#[cfg(test)]
pub(crate) const FAKE_SIGN_IN_ID: &str = "rsi_00000000000000000000000001";

#[cfg(test)]
pub(crate) fn fake_sign_in_program(state: &std::path::Path) -> SignInProgram {
    use std::os::unix::fs::PermissionsExt as _;
    let program = state.join("fake-claude-sign-in");
    std::fs::write(
        &program,
        "#!/bin/sh\ntest \"$*\" = 'auth status --json' || exit 1\n\
         printf '%s\\n' '{\"loggedIn\":true,\"authMethod\":\"claude.ai\"}'\n",
    )
    .unwrap();
    std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o700)).unwrap();
    SignInProgram::new(&program)
}

pub(super) struct SignInSelection {
    pub(super) path: PathBuf,
    pub(super) generation: u64,
    pub(super) unmet: Option<StepCredentialOutcome>,
}

#[derive(Default)]
struct SignInState {
    sessions: BTreeMap<String, SessionDriver>,
    pending: BTreeMap<String, PendingInstall>,
    held: Vec<SignInReadiness>,
    ending: BTreeSet<String>,
    busy: bool,
    first_answer: bool,
    report_due: bool,
}

struct PendingInstall {
    session_id: String,
    generation: u64,
    completed: CompletedSession,
}

pub(crate) struct SignIns {
    program: Option<SignInProgram>,
    directories: SignInDirectories,
    runtime: Handle,
    recorder: Arc<Recorder>,
    state: Mutex<SignInState>,
    polling: watch::Sender<bool>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ExchangeFailure {
    Cloud(CloudFailure),
    Directory(io::ErrorKind),
}

pub(super) struct Exchange {
    pub(super) held: Vec<SignInReadiness>,
    pub(super) busy: bool,
    pub(super) changed: bool,
    pub(super) result: Result<(), ExchangeFailure>,
}

impl From<CloudFailure> for ExchangeFailure {
    fn from(failure: CloudFailure) -> Self {
        Self::Cloud(failure)
    }
}

impl From<io::Error> for ExchangeFailure {
    fn from(error: io::Error) -> Self {
        Self::Directory(error.kind())
    }
}

impl SignIns {
    pub(crate) fn open(
        runtime: Handle,
        directory: &LoginDirectory,
        program: Option<SignInProgram>,
        recorder: Arc<Recorder>,
    ) -> io::Result<Self> {
        Ok(Self {
            program,
            directories: SignInDirectories::open(directory)?,
            runtime,
            recorder,
            state: Mutex::default(),
            polling: watch::Sender::new(false),
        })
    }

    pub(crate) fn step_view_root(&self) -> useful_execution::StepViewRoot {
        self.directories.step_view_root()
    }

    pub(crate) fn polling(&self) -> watch::Receiver<bool> {
        self.polling.subscribe()
    }

    /// Ordinary setup passes read installed sign-ins. The active-session
    /// driver repeats the report using that inventory and any new installs.
    pub(super) fn exchange(
        &self,
        cloud: &dyn AgentLoginCloud,
        mode: Option<CredentialMode>,
        previous: Option<&[SignInReadiness]>,
        holds: &LoginHolds,
    ) -> Exchange {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let before = state.held.clone();
        let mut result = Ok(());
        if mode == Some(CredentialMode::Host) {
            state.sessions.clear();
            state.pending.clear();
            state.report_due = false;
            state.busy = false;
            if let Some(previous) = previous {
                result = self
                    .read_held(&state.held, previous)
                    .map(|held| state.held = held)
                    .map_err(ExchangeFailure::from);
            }
        } else {
            result =
                self.exchange_locked(|report| cloud.sign_ins(report), previous, holds, &mut state);
        }
        let active = !state.sessions.is_empty() || state.report_due;
        self.polling
            .send_if_modified(|polling| std::mem::replace(polling, active) != active);
        Exchange {
            held: state.held.clone(),
            busy: state.busy,
            changed: state.held != before,
            result,
        }
    }

    fn exchange_locked(
        &self,
        request: impl FnOnce(&SignInReport<'_>) -> Result<SignInAnswer, CloudFailure>,
        previous: Option<&[SignInReadiness]>,
        holds: &LoginHolds,
        state: &mut SignInState,
    ) -> Result<(), ExchangeFailure> {
        if let Some(previous) = previous {
            state.held = self.read_held(&state.held, previous)?;
        } else if state.sessions.is_empty() && !state.report_due {
            return Ok(());
        }
        {
            let holds = holds.lock();
            for sign_in in &mut state.held {
                if let Some(last_use) = holds.sign_in_use(&sign_in.id, sign_in.generation)
                    && let Ok(at) = last_use.at.format(&Rfc3339)
                {
                    sign_in.last_use = Some(last_use.outcome);
                    sign_in.last_use_at = Some(at);
                    sign_in.resets_at = (last_use.outcome == AgentLoginUse::Exhausted)
                        .then_some(last_use.resets_at)
                        .flatten()
                        .and_then(|reset| reset.format(&Rfc3339).ok());
                }
            }
        }
        let reports: Vec<_> = state
            .sessions
            .iter()
            .filter_map(|(id, session)| session.report(id))
            .collect();
        let answer = request(&SignInReport::new(&state.held, &reports))?;

        // The first successful answer is the point at which an interrupted
        // runner can dispose of its old stages. A failed request changes no
        // directory and cannot cancel a running session.
        if !state.first_answer {
            self.directories.clear_interrupted_staging()?;
            state.first_answer = true;
        }

        let desired: BTreeMap<_, _> = answer
            .sign_ins
            .iter()
            .map(|entry| (entry.id.as_str(), entry))
            .collect();
        let open: BTreeMap<_, _> = answer
            .sessions
            .iter()
            .map(|session| (session.id.as_str(), session.sign_in_id.as_str()))
            .collect();
        if state.sessions.iter().any(|(id, driver)| {
            open.get(id.as_str())
                .is_some_and(|sign_in_id| *sign_in_id != driver.sign_in_id)
        }) {
            return Err(CloudFailure::InvalidResponse.into());
        }
        let completions: Vec<_> = reports
            .iter()
            .filter_map(|report| {
                matches!(report.progress, SessionProgress::Completed).then_some(report.id.as_str())
            })
            .collect();
        for (session_id, mut driver) in state
            .sessions
            .extract_if(.., |id, _| !open.contains_key(id.as_str()))
        {
            // A dropped session with no sent completion was cancelled or
            // expired. Its child and stage belong to that session alone.
            if completions.contains(&session_id.as_str())
                && let Some(entry) = desired.get(driver.sign_in_id.as_str())
                && Some(entry.generation) > driver.prior_generation
                && let Some(completed) = driver.take_completed()
            {
                state.pending.insert(
                    driver.sign_in_id.clone(),
                    PendingInstall {
                        session_id,
                        generation: entry.generation,
                        completed,
                    },
                );
            }
        }
        state.report_due = false;
        state.busy = false;
        state.ending = state
            .held
            .iter()
            .filter(|entry| !desired.contains_key(entry.id.as_str()))
            .map(|entry| entry.id.clone())
            .collect();
        state.pending.retain(|id, pending| {
            desired
                .get(id.as_str())
                .is_some_and(|entry| entry.generation == pending.generation)
        });
        holds.lock().retain_sign_in_changes(|id| {
            state.ending.contains(id) || state.pending.contains_key(id)
        });
        let removed = self.remove_ended(holds, state);
        let installed = self.install_pending(holds, state);
        // The generation record commits an install. Cleaning its old
        // directory is independent and can be retried on another answer.
        let cleanup = self
            .directories
            .clear_previous()
            .map_err(ExchangeFailure::from);
        for mut session in answer.sessions {
            let prior_generation = desired
                .get(session.sign_in_id.as_str())
                .map(|entry| entry.generation);
            let driver = state.sessions.entry(session.id.clone()).or_insert_with(|| {
                SessionDriver::start(
                    &self.runtime,
                    self.program.as_ref(),
                    &self.directories,
                    &session,
                    prior_generation,
                    &self.recorder,
                )
            });
            if let Some(code) = session.sealed_code.take() {
                driver.submit(code);
            }
        }
        removed.and(installed).and(cleanup)
    }

    fn install_pending(
        &self,
        holds: &LoginHolds,
        state: &mut SignInState,
    ) -> Result<(), ExchangeFailure> {
        let mut failure = None;
        state.pending.retain(|id, pending| {
            let Some(mut change) = holds.change_sign_in(id) else {
                state.busy = true;
                return true;
            };
            if state.held.len() >= MAXIMUM_SIGN_INS && !state.held.iter().any(|held| held.id == *id)
            {
                return true;
            }
            if let Err(error) = self.directories.install(
                &pending.completed.stage,
                &pending.session_id,
                id,
                pending.generation,
            ) {
                failure = Some(error.into());
                return true;
            }
            state.held.retain(|held| held.id != *id);
            state.held.push(readiness(
                id.clone(),
                pending.generation,
                &pending.completed.status,
                None,
            ));
            state.held.sort_by(|first, second| first.id.cmp(&second.id));
            change.sign_in_changed(id);
            state.report_due = true;
            false
        });
        failure.map_or(Ok(()), Err)
    }

    fn remove_ended(
        &self,
        holds: &LoginHolds,
        state: &mut SignInState,
    ) -> Result<(), ExchangeFailure> {
        let mut failure = None;
        state.held.retain(|held| {
            if !state.ending.contains(&held.id) {
                return true;
            }
            let Some(change) = holds.change_sign_in(&held.id) else {
                state.busy = true;
                return true;
            };
            // Acquiring a sign-in also locks this exchange's state. The
            // registry can serve unrelated steps while Claude logs out here.
            drop(change);
            if let Some(program) = &self.program {
                match self.directories.open_installed(&held.id) {
                    Ok(Some(directory)) => self.runtime.block_on(program.logout(&directory)),
                    Ok(None) => {}
                    Err(error) => {
                        failure = Some(error.into());
                        return true;
                    }
                }
            }
            let Some(mut change) = holds.change_sign_in(&held.id) else {
                state.busy = true;
                return true;
            };
            if let Err(error) = self.directories.remove(&held.id) {
                failure = Some(error.into());
                return true;
            }
            change.sign_in_changed(&held.id);
            state.ending.remove(&held.id);
            state.report_due = true;
            false
        });
        failure.map_or(Ok(()), Err)
    }

    /// Leases the generation actually on disk. Cloud can name a renewal
    /// whose stage is ready while a current step still holds the old login.
    /// Any other generation mismatch must wait for setup.
    pub(super) fn hold(
        &self,
        holds: &LoginHolds,
        lease_id: &str,
        mut hold: LoginHold,
        retrying: bool,
        now: OffsetDateTime,
    ) -> Option<SignInSelection> {
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let current = state
            .held
            .iter()
            .find(|held| held.id == hold.agent_login_id)?;
        if state.ending.contains(&current.id)
            || (current.generation != hold.generation
                && !state
                    .pending
                    .get(&current.id)
                    .is_some_and(|pending| pending.generation == hold.generation))
        {
            return None;
        }
        let mut holds = holds.lock();
        if current.generation != hold.generation && !holds.holds_sign_in(&current.id) {
            return None;
        }
        let mut readiness = current.clone();
        if let Some(last_use) = holds.sign_in_use(&current.id, current.generation) {
            readiness.last_use = Some(last_use.outcome);
            readiness.resets_at = last_use
                .resets_at
                .and_then(|reset| reset.format(&Rfc3339).ok());
        }
        let installed = self.directories.installed(&current.id).ok()??;
        if installed.generation != current.generation {
            return None;
        }
        let path = self.directories.visible_path(&installed).ok()?;
        hold.generation = current.generation;
        // A retry leases a refused or exhausted sign-in again; a signed-out one has no login.
        let unmet = readiness
            .failure_code_at(now)
            .and_then(|reason| match reason {
                "refused" | "exhausted" if retrying => None,
                "refused" => Some(StepCredentialOutcome::unmet(CredentialWaitReason::Refused)),
                "exhausted" => Some(StepCredentialOutcome::Unmet {
                    reason: CredentialWaitReason::Exhausted,
                    resets_at: readiness
                        .resets_at
                        .as_deref()
                        .and_then(|reset| OffsetDateTime::parse(reset, &Rfc3339).ok())
                        .and_then(|reset| u64::try_from(reset.unix_timestamp()).ok()),
                    no_member: false,
                }),
                _ => Some(StepCredentialOutcome::unmet(CredentialWaitReason::Expired)),
            });
        (unmet.is_some() || holds.take_sign_in(lease_id, hold)).then_some(SignInSelection {
            path,
            generation: installed.generation,
            unmet,
        })
    }

    fn read_held(
        &self,
        current: &[SignInReadiness],
        previous: &[SignInReadiness],
    ) -> io::Result<Vec<SignInReadiness>> {
        let stored = self.directories.stored()?;
        if stored.len() > MAXIMUM_SIGN_INS {
            return Err(io::ErrorKind::InvalidData.into());
        }
        self.runtime.block_on(
            stream::iter(stored)
                .map(|stored| async move {
                    let status = match &self.program {
                        Some(program) => match self.directories.open_stored(&stored)? {
                            Some(directory) => program.status(&directory).await,
                            None => LoginStatus::SIGNED_OUT,
                        },
                        None => LoginStatus::SIGNED_OUT,
                    };
                    let last_use = current.iter().chain(previous).find(|sign_in| {
                        sign_in.id == stored.id && sign_in.generation == stored.generation
                    });
                    Ok(readiness(stored.id, stored.generation, &status, last_use))
                })
                .buffered(8)
                .try_collect(),
        )
    }

    #[cfg(test)]
    pub(super) fn install_for_test(&self, id: &str, generation: u64) -> PathBuf {
        const SESSION: &str = "rss_00000000000000000000000001";
        let mut state = self.state.lock().unwrap();
        let stage = self.directories.stage(SESSION).unwrap();
        std::fs::write(
            self.directories.staging_path(SESSION).join("generation"),
            generation.to_string(),
        )
        .unwrap();
        self.directories
            .install(&stage, SESSION, id, generation)
            .unwrap();
        self.directories.clear_previous().unwrap();
        let status = LoginStatus {
            state: crate::control_protocol::SignInState::SignedIn,
            login_expires_at: None,
        };
        state.held.retain(|held| held.id != id);
        state
            .held
            .push(readiness(id.to_owned(), generation, &status, None));
        self.directories.path(id)
    }
}

fn readiness(
    id: String,
    generation: u64,
    status: &LoginStatus,
    previous: Option<&SignInReadiness>,
) -> SignInReadiness {
    SignInReadiness {
        id,
        generation,
        state: status.state,
        login_expires_at: status.login_expires_at.clone(),
        last_use: previous.and_then(|entry| entry.last_use),
        last_use_at: previous.and_then(|entry| entry.last_use_at.clone()),
        resets_at: previous.and_then(|entry| entry.resets_at.clone()),
    }
}
