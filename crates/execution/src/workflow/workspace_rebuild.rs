use std::collections::BTreeMap;
use std::io;
use std::os::fd::AsFd;
use std::path::Path;
use std::process::{ExitStatus, Stdio};
use std::time::Duration;

use super::admission::{AdmittedWorkflow, ResolvedStepEnvironment, StepCredentialOutcome};
use super::artifact::{ArtifactStaging, ArtifactStagingFailure};
use super::document::IntegrationProvider;
use super::evidence::CREDENTIAL_CAUSE_NO_MEMBER;
use super::execution_root::AdmittedWorkingDirectory;
use super::input::{
    InputPreparationFailure, InputStaging, InputStagingFailure, InputValue, InputView,
};
use super::publication::{FailureCauseV1, FailureCodeV1, FailureDiagnosticV1, start_failure_cause};
use super::step_runtime::{
    CommandLaunchCause, PreparedCommand, StepStartFailure, classify_launch_failure,
    prepare_command, resolve_step_working_directory,
};
use super::validated::ValidatedWorkspaceRebuild;
use super::wait::CredentialWaitReason;
use crate::owned_tree::RemovalError;
use crate::process::ManagedProcessGroup;

const CHECK_POLL: Duration = Duration::from_millis(20);

pub(super) enum WorkspaceRebuildOutcome {
    Rebuilt,
    Failed(Box<WorkspaceRebuildFailure>),
    Refused(WorkspaceRebuildRefusal),
    Interrupted,
}

#[derive(Debug)]
pub enum WorkspaceRebuildRefusal {
    HostFailure {
        exit_code: i32,
    },
    CredentialUnmet {
        provider: IntegrationProvider,
        reason: Option<CredentialWaitReason>,
    },
}

pub(super) struct WorkspaceRebuildFailure {
    pub(super) cause: FailureCauseV1,
    pub(super) diagnostic: Option<FailureDiagnosticV1>,
}

impl WorkspaceRebuildOutcome {
    pub(super) fn failed(cause: FailureCauseV1, diagnostic: Option<FailureDiagnosticV1>) -> Self {
        Self::Failed(Box::new(WorkspaceRebuildFailure { cause, diagnostic }))
    }
}

/// Runs before a continuation attempt begins. The caller must run this on a blocking
/// thread and hold the run's controls lock.
pub(super) fn run_workspace_rebuild(
    admitted: &AdmittedWorkflow,
    step: &str,
    rebuild: &ValidatedWorkspaceRebuild,
    values: &BTreeMap<String, InputValue<'_>>,
    interrupted: impl Fn() -> bool,
) -> WorkspaceRebuildOutcome {
    if interrupted() {
        return WorkspaceRebuildOutcome::Interrupted;
    }
    let Some(workspaces) = admitted.step_workspaces() else {
        return failed(FailureCodeV1::WorkingDirectoryUnavailable, None);
    };
    let directory = match workspaces.prepare_rebuild() {
        Ok(directory) => directory,
        Err(error) => {
            return failed(
                FailureCodeV1::WorkingDirectoryUnavailable,
                Some(error.raw_os_error()),
            );
        }
    };
    let outcome = match directory.establish(step) {
        Ok(()) => match resolve_step_working_directory(admitted, step, None) {
            Ok(cwd) => execute_rebuild(
                admitted,
                cwd,
                admitted.workspace_rebuild_environment(step),
                rebuild,
                values,
                &workspaces.private_directory(),
                interrupted,
            ),
            Err(failure) => start_failure(StepStartFailure::WorkingDirectory(failure)),
        },
        Err(error) => {
            let os_error = match error {
                RemovalError::Filesystem(errno) => Some(errno.raw_os_error()),
                RemovalError::Replaced => None,
            };
            failed(FailureCodeV1::WorkingDirectoryUnavailable, os_error)
        }
    };
    if !matches!(outcome, WorkspaceRebuildOutcome::Rebuilt)
        && let Err(error) = directory.remove(step)
    {
        tracing::warn!(failure = ?error, "workspace rebuild cleanup failed");
    }
    outcome
}

/// Runs in the admitted execution root as it stands. The caller holds the run's
/// controls lock, as for a named workspace rebuild.
pub(super) fn run_starting_workspace_rebuild(
    admitted: &AdmittedWorkflow,
    rebuild: &ValidatedWorkspaceRebuild,
    values: &BTreeMap<String, InputValue<'_>>,
    private_directory: &Path,
    interrupted: impl Fn() -> bool,
) -> WorkspaceRebuildOutcome {
    let cwd = match admitted
        .execution()
        .root_identity()
        .select_working_directory(None)
    {
        Ok(cwd) => cwd,
        Err(failure) => return start_failure(StepStartFailure::WorkingDirectory(failure.into())),
    };
    execute_rebuild(
        admitted,
        cwd,
        admitted.starting_workspace_rebuild_environment(),
        rebuild,
        values,
        private_directory,
        interrupted,
    )
}

fn execute_rebuild(
    admitted: &AdmittedWorkflow,
    cwd: AdmittedWorkingDirectory,
    (environment, outcomes): (
        ResolvedStepEnvironment,
        BTreeMap<IntegrationProvider, StepCredentialOutcome>,
    ),
    rebuild: &ValidatedWorkspaceRebuild,
    values: &BTreeMap<String, InputValue<'_>>,
    private_directory: &Path,
    interrupted: impl Fn() -> bool,
) -> WorkspaceRebuildOutcome {
    for (provider, outcome) in outcomes {
        let reason = match outcome {
            StepCredentialOutcome::Met => continue,
            StepCredentialOutcome::Unmet { reason, .. } => Some(reason),
            StepCredentialOutcome::Unanswered => None,
            // No side can supply or repair it, so the rebuild fails as a step's start would.
            StepCredentialOutcome::Unavailable => {
                return start_failure(StepStartFailure::CredentialUnavailable { provider });
            }
        };
        return WorkspaceRebuildOutcome::Refused(WorkspaceRebuildRefusal::CredentialUnmet {
            provider,
            reason,
        });
    }
    let ResolvedStepEnvironment {
        mut environment,
        leases: _leases,
    } = environment;
    let _inputs = if values.is_empty() {
        None
    } else {
        match stage_inputs(admitted, private_directory, values) {
            Ok(view) => {
                environment = environment
                    .with_variable("USEFUL_STEP_INPUTS".into(), view.path().as_os_str().into());
                Some(view)
            }
            Err(failure) => return failure.into_outcome(),
        }
    };

    let mut command = match prepare_command(&rebuild.argv, cwd, environment)
        .and_then(PreparedCommand::into_command)
    {
        Ok(command) => command,
        Err(failure) => return start_failure(failure),
    };
    let stdout = match io::stderr().as_fd().try_clone_to_owned() {
        Ok(stderr) => Stdio::from(stderr),
        Err(error) => return launch_failure(&error, CommandLaunchCause::StreamsUnavailable),
    };
    command.stdout(stdout).stderr(Stdio::inherit());
    if interrupted() {
        return WorkspaceRebuildOutcome::Interrupted;
    }
    let mut process = match ManagedProcessGroup::spawn(&mut command) {
        Ok(process) => process,
        Err(error) => return launch_failure(&error, CommandLaunchCause::Spawn),
    };
    loop {
        if interrupted() {
            process.terminate();
            return WorkspaceRebuildOutcome::Interrupted;
        }
        match process.try_wait() {
            Ok(Some(status)) => return exit_outcome(status, rebuild),
            Ok(None) => useful_support::sleep(CHECK_POLL),
            Err(error) => {
                process.terminate();
                return failed(FailureCodeV1::CommandWaitFailed, error.raw_os_error());
            }
        }
    }
}

enum RebuildInputFailure {
    Staging(InputStagingFailure),
    ArtifactStaging(ArtifactStagingFailure),
    Materialization(InputPreparationFailure),
}

impl RebuildInputFailure {
    fn into_outcome(self) -> WorkspaceRebuildOutcome {
        match self {
            Self::Staging(error) => {
                tracing::warn!(failure = ?error, "workspace rebuild input staging failed");
            }
            Self::ArtifactStaging(error) => {
                tracing::warn!(failure = ?error, "workspace rebuild artifact staging failed");
            }
            Self::Materialization(failure) => {
                return start_failure(StepStartFailure::InputPreparation(failure));
            }
        }
        failed(FailureCodeV1::InputStagingUnavailable, None)
    }
}

fn stage_inputs(
    admitted: &AdmittedWorkflow,
    private_directory: &Path,
    values: &BTreeMap<String, InputValue<'_>>,
) -> Result<InputView, RebuildInputFailure> {
    let inputs = InputStaging::create(admitted.execution(), private_directory)
        .map_err(RebuildInputFailure::Staging)?;
    let artifacts = ArtifactStaging::create(admitted.execution(), private_directory)
        .map_err(RebuildInputFailure::ArtifactStaging)?;
    inputs
        .materialize(values, &artifacts)
        .map_err(RebuildInputFailure::Materialization)
}

fn exit_outcome(
    status: ExitStatus,
    rebuild: &ValidatedWorkspaceRebuild,
) -> WorkspaceRebuildOutcome {
    if status.success() {
        return WorkspaceRebuildOutcome::Rebuilt;
    }
    let exit_code = status.code();
    if let Some(exit_code) = exit_code
        && u8::try_from(exit_code)
            .is_ok_and(|code| rebuild.infrastructure_exit_codes.contains(&code))
    {
        return WorkspaceRebuildOutcome::Refused(WorkspaceRebuildRefusal::HostFailure {
            exit_code,
        });
    }
    let mut failure = FailureCauseV1::code(FailureCodeV1::CommandExit);
    failure.exit_code = exit_code;
    WorkspaceRebuildOutcome::failed(failure, None)
}

fn start_failure(failure: StepStartFailure) -> WorkspaceRebuildOutcome {
    let diagnostic = match &failure {
        StepStartFailure::CredentialUnavailable { provider } => Some(FailureDiagnosticV1 {
            credential_provider: Some(provider.as_str().to_owned()),
            credential_cause: Some(CREDENTIAL_CAUSE_NO_MEMBER.to_owned()),
            ..FailureDiagnosticV1::default()
        }),
        _ => None,
    };
    WorkspaceRebuildOutcome::failed(start_failure_cause(&failure), diagnostic)
}

fn launch_failure(error: &io::Error, stage: CommandLaunchCause) -> WorkspaceRebuildOutcome {
    let failure = classify_launch_failure(error, stage);
    WorkspaceRebuildOutcome::failed(
        start_failure_cause(&StepStartFailure::CommandLaunch(failure)),
        Some(FailureDiagnosticV1 {
            launch_failure: Some(stage.slug().to_owned()),
            os_error: error.raw_os_error(),
            ..FailureDiagnosticV1::default()
        }),
    )
}

fn failed(code: FailureCodeV1, os_error: Option<i32>) -> WorkspaceRebuildOutcome {
    WorkspaceRebuildOutcome::failed(
        FailureCauseV1::code(code),
        os_error.map(|os_error| FailureDiagnosticV1 {
            os_error: Some(os_error),
            ..FailureDiagnosticV1::default()
        }),
    )
}

#[cfg(test)]
mod tests;
