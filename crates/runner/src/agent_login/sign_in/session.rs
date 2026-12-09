//! In-memory state of one login process. The private key and opened submission code
//! stay in its task.

use std::mem;
use std::sync::{Arc, Mutex, PoisonError};

use opentelemetry::KeyValue;
use tokio::runtime::Handle;
use tokio::sync::{OwnedSemaphorePermit, oneshot};

use super::directories::{SignInDirectories, StagingDirectory};
use super::program::{LoginCause, LoginFailure, LoginStage, LoginStatus, SignInProgram};
use super::wire::{
    FailureReason, Method, OpenSession, Provider, SessionProgress, SessionReport, SessionState,
};
use crate::telemetry::{Outcome, Recorder, attribute};

/// The record a login writes when it fails for a cause its closed reason does not say.
pub(super) const SESSION_EVENT: &str = "runner.sign_in_session";

#[derive(Default)]
enum Progress {
    #[default]
    Starting,
    Awaiting(SessionProgress),
    UnacknowledgedPrompt {
        report: SessionProgress,
        completed: Option<LoginStatus>,
    },
    Completed(LoginStatus),
    Failed(FailureReason),
}

pub(super) struct CompletedSession {
    pub(super) stage: StagingDirectory,
    pub(super) status: LoginStatus,
}

/// The in-flight session's handle and its report at the time of an exchange.
pub(super) struct SessionDriver {
    pub(super) sign_in_id: String,
    pub(super) provider: Provider,
    pub(super) prior_generation: Option<u64>,
    progress: Arc<Mutex<Progress>>,
    code: Option<oneshot::Sender<Vec<u8>>>,
    /// The login's directory, which the driver owns so that the login's task,
    /// on the runner's executor, never creates or removes it.
    stage: Option<StagingDirectory>,
    /// Hands the directory to the task when the driver ends first, so the
    /// task removes it only after its program has been stopped.
    stop: Option<oneshot::Sender<StagingDirectory>>,
}

impl SessionDriver {
    /// Starts the session's login. The caller is off the runner's executor:
    /// the staging directory is created here, not in the login's task.
    pub(super) fn start(
        runtime: &Handle,
        program: Option<&SignInProgram>,
        directories: &SignInDirectories,
        session: &OpenSession,
        prior_generation: Option<u64>,
        recorder: &Arc<Recorder>,
        browser_permit: Option<OwnedSemaphorePermit>,
    ) -> Self {
        let mut driver = Self {
            sign_in_id: session.sign_in_id.clone(),
            provider: session.provider,
            prior_generation,
            progress: Arc::default(),
            code: None,
            stage: None,
            stop: None,
        };
        let program = match program {
            // The earlier login process is gone.
            _ if !matches!(session.state, SessionState::Starting) => {
                return driver.failed(FailureReason::SignInIncomplete);
            }
            None => return driver.failed(FailureReason::ProgramUnavailable),
            Some(program) => program.clone(),
        };
        let stage = directories.stage(&session.id).and_then(|stage| {
            let directory = directories.open_staging(&stage)?;
            Ok((stage, directory))
        });
        let (stage, directory) = match stage {
            Ok(stage) => stage,
            Err(error) => {
                let failure = LoginFailure::new(
                    FailureReason::StartFailed,
                    LoginStage::Staging,
                    LoginCause::Io(error.kind()),
                );
                record_failure(recorder, failure);
                return driver.failed(failure.reason);
            }
        };
        if let Err(failure) = program.prepare_home(&directory) {
            record_failure(recorder, failure);
            return driver.failed(failure.reason);
        }
        let progress = Arc::clone(&driver.progress);
        let recorder = Arc::clone(recorder);
        let id = session.id.clone();
        let (method, sso) = (session.method, session.sso);
        let (send, receive) = oneshot::channel();
        let (stop, mut stopped) = oneshot::channel::<StagingDirectory>();
        if !matches!(method, Method::DeviceCode) {
            driver.code = Some(send);
        }
        driver.stage = Some(stage);
        driver.stop = Some(stop);
        runtime.spawn(async move {
            let awaiting = |report| {
                *progress.lock().unwrap_or_else(PoisonError::into_inner) =
                    if matches!(method, Method::DeviceCode) {
                        Progress::Awaiting(report)
                    } else {
                        Progress::UnacknowledgedPrompt {
                            report,
                            completed: None,
                        }
                    };
            };
            let mut browser = None;
            let login = async {
                match method {
                    Method::DeviceCode => program.device_login(&directory, awaiting).await,
                    Method::Browser => {
                        let child = browser.insert(program.spawn_browser(&directory)?);
                        program
                            .browser_login(&directory, child, &id, receive, awaiting)
                            .await
                    }
                    Method::Claudeai | Method::Console => {
                        program
                            .claude_login(&directory, method, sso, &id, receive, awaiting)
                            .await
                    }
                }
            };
            let (result, mut handed) = tokio::select! {
                biased;
                handed = &mut stopped => (None, handed.ok()),
                result = login => (Some(result), None),
            };
            if let Some(mut child) = browser {
                // Reap the browser process before another login can bind its port.
                let _ = child.kill().await;
            }
            if let Some(result) = result {
                let mut progress = progress.lock().unwrap_or_else(PoisonError::into_inner);
                match result {
                    Ok(status) => match &mut *progress {
                        Progress::UnacknowledgedPrompt { completed, .. } => {
                            *completed = Some(status)
                        }
                        _ => *progress = Progress::Completed(status),
                    },
                    Err(failure) => {
                        record_failure(&recorder, failure);
                        *progress = Progress::Failed(failure.reason);
                    }
                }
                // A driver that ends from here on keeps its directory.
                stopped.close();
                handed = stopped.try_recv().ok();
            }
            drop(browser_permit);
            if let Some(stage) = handed {
                // Removing a directory blocks, so it leaves the executor.
                let _ = tokio::task::spawn_blocking(move || drop(stage)).await;
            }
        });
        driver
    }

    fn failed(self, reason: FailureReason) -> Self {
        *self.progress.lock().unwrap_or_else(PoisonError::into_inner) = Progress::Failed(reason);
        self
    }

    pub(super) fn submit(&mut self, sealed_code: Vec<u8>) {
        if let Some(sender) = self.code.take() {
            let _ = sender.send(sealed_code);
        }
    }

    pub(super) fn observe_cloud_state(&self, state: SessionState) {
        if matches!(
            state,
            SessionState::AwaitingCode | SessionState::CodeSubmitted
        ) {
            let mut progress = self.progress.lock().unwrap_or_else(PoisonError::into_inner);
            // Cloud accepts completion only after acknowledging the prompt.
            if matches!(*progress, Progress::UnacknowledgedPrompt { .. })
                && let Progress::UnacknowledgedPrompt { report, completed } =
                    mem::take(&mut *progress)
            {
                *progress = completed.map_or(Progress::Awaiting(report), Progress::Completed);
            }
        }
    }

    pub(super) fn report(&self, id: &str) -> Option<SessionReport> {
        let progress = match &*self.progress.lock().unwrap_or_else(PoisonError::into_inner) {
            Progress::Starting => return None,
            Progress::Awaiting(report) | Progress::UnacknowledgedPrompt { report, .. } => {
                report.clone()
            }
            Progress::Completed(_) => SessionProgress::Completed,
            Progress::Failed(failure_reason) => SessionProgress::Failed {
                failure_reason: *failure_reason,
            },
        };
        Some(SessionReport {
            id: id.to_owned(),
            progress,
        })
    }

    pub(super) fn take_completed(&mut self) -> Option<CompletedSession> {
        let mut progress = self.progress.lock().unwrap_or_else(PoisonError::into_inner);
        if matches!(*progress, Progress::Completed(_))
            && let Some(stage) = self.stage.take()
            && let Progress::Completed(status) = mem::take(&mut *progress)
        {
            return Some(CompletedSession { stage, status });
        }
        None
    }
}

impl Drop for SessionDriver {
    fn drop(&mut self) {
        // A task that has ended has already stopped its program, and gives
        // the directory back for the driver to remove where it is dropped.
        if let (Some(stage), Some(stop)) = (self.stage.take(), self.stop.take()) {
            drop(stop.send(stage));
        }
    }
}

/// A failed login's closed reason says what Cloud and the member do next;
/// its stage and cause, which no report carries, are recorded here.
fn record_failure(recorder: &Recorder, failure: LoginFailure) {
    recorder
        .start(
            SESSION_EVENT,
            [
                KeyValue::new(attribute::ERROR_TYPE, "runner_sign_in_session_failed"),
                KeyValue::new(attribute::FAILURE_CODE, failure.reason.as_str()),
                KeyValue::new(attribute::DIAGNOSTIC_STAGE, failure.stage.as_str()),
                KeyValue::new(attribute::FAILURE_CAUSE_TYPE, failure.cause.as_str()),
            ],
        )
        .finish(Outcome::Failure);
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;

    use super::*;
    use crate::agent_login::directory::LoginDirectory;
    use crate::agent_login::sign_in::wire::SignInAnswer;
    use crate::service::with_watchdog;
    use crate::telemetry::test_recorder;

    fn open_session(state: &str) -> OpenSession {
        let fixture = if state == "awaiting_approval" {
            include_bytes!(
                "../../../../../tests/fixtures/runner-credential-sign-ins/v1/response-codex.json"
            )
            .as_slice()
        } else {
            include_bytes!(
                "../../../../../tests/fixtures/runner-credential-sign-ins/v1/response.json"
            )
            .as_slice()
        };
        let mut fixture: serde_json::Value = serde_json::from_slice(fixture).unwrap();
        fixture["sessions"][0]["state"] = state.into();
        if state != "code_submitted" {
            fixture["sessions"][0]
                .as_object_mut()
                .unwrap()
                .remove("sealedCode");
        }
        SignInAnswer::decode(&serde_json::to_vec(&fixture).unwrap())
            .unwrap()
            .sessions
            .remove(0)
    }

    // The closed reason a member sees does not say why a login failed, so the
    // runner's record must: a program that prints no address and a program the
    // runner cannot start both report `start_failed`.
    #[tokio::test]
    async fn a_failed_login_records_its_stage_and_cause_and_keeps_no_directory() {
        let root = tempfile::tempdir().unwrap();
        let directories =
            SignInDirectories::open(&LoginDirectory::beside(&root.path().join("state"))).unwrap();
        let session = open_session("starting");
        let stage = directories.staging_path(&session.id);
        let silent = root.path().join("silent-claude");
        std::fs::write(&silent, "#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&silent, std::fs::Permissions::from_mode(0o700)).unwrap();
        let unreadable = root.path().join("unreadable-claude");
        std::fs::write(&unreadable, "").unwrap();
        std::fs::set_permissions(&unreadable, std::fs::Permissions::from_mode(0o600)).unwrap();

        for (program, stage_name, cause) in [
            (&silent, "address", "no_address"),
            (&unreadable, "spawn", "permission_denied"),
        ] {
            let (recorder, capture) = test_recorder("sign-in-session");
            let driver = SessionDriver::start(
                &Handle::current(),
                Some(&SignInProgram::new(program)),
                &directories,
                &session,
                None,
                &recorder,
                None,
            );
            with_watchdog(capture.wait_for_event(SESSION_EVENT))
                .await
                .expect("the failed login should be recorded");
            let record = capture.event(SESSION_EVENT);
            assert_eq!(record["um.outcome"], "failure", "{record:?}");
            assert_eq!(record["um.failure.code"], "start_failed", "{record:?}");
            assert_eq!(record["um.diagnostic.stage"], stage_name, "{record:?}");
            assert_eq!(record["um.failure.cause_type"], cause, "{record:?}");
            assert!(matches!(
                driver.report(&session.id).unwrap().progress,
                SessionProgress::Failed {
                    failure_reason: FailureReason::StartFailed
                },
            ));
            assert!(stage.is_dir());
            drop(driver);
            assert!(!stage.exists());
        }
    }

    #[tokio::test]
    async fn a_restarted_runner_fails_open_sessions_that_already_started() {
        let root = tempfile::tempdir().unwrap();
        let directories =
            SignInDirectories::open(&LoginDirectory::beside(&root.path().join("state"))).unwrap();
        let (recorder, _capture) = test_recorder("sign-in-session");
        for state in ["code_submitted", "awaiting_code", "awaiting_approval"] {
            let session = &open_session(state);
            let driver = SessionDriver::start(
                &Handle::current(),
                None,
                &directories,
                session,
                None,
                &recorder,
                None,
            );
            let report = driver.report(&session.id).unwrap();
            assert!(matches!(
                report.progress,
                SessionProgress::Failed {
                    failure_reason: FailureReason::SignInIncomplete
                },
            ));
            assert!(driver.stage.is_none());
        }
    }
}
