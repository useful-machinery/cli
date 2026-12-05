use std::collections::BTreeMap;
use std::os::fd::OwnedFd;
use std::path::PathBuf;
use std::sync::Arc;

use rustix::fs::{AtFlags, Mode, mkdirat, unlinkat};
use rustix::io::Errno;

use super::admission::AdmittedWorkflow;
use super::execution_root::AdmittedExecutionRoot;
use super::local_run::{
    LocalRunDirectoryError, PRIVATE_DIRECTORY, WorkspaceRebuildInput, create_or_open_directory,
    open_directory_at,
};
use super::step_runtime::WorkingDirectoryFailure;
use super::validated::{StepWorkspace, ValidatedWorkspaceRebuild};
use crate::owned_tree::{self, RemovalError, remove_tree_at};

pub(super) const WORKSPACES_DIRECTORY: &str = "workspaces";

/// The checkout passed to a child workflow. The admitted directory handle stays
/// bound while a stage is prepared and while its processes run.
#[derive(Clone, Debug)]
pub struct ChildWorkspace {
    pub(super) root: AdmittedExecutionRoot,
    pub(super) checkpoint: Option<Result<Arc<ResolvedWorkspaceCheckpoint>, String>>,
}

impl ChildWorkspace {
    pub(super) fn new(root: AdmittedExecutionRoot) -> Self {
        Self {
            root,
            checkpoint: None,
        }
    }

    pub fn with_checkpoint(
        mut self,
        checkpoint: Result<ResolvedWorkspaceCheckpoint, String>,
    ) -> Self {
        self.checkpoint = Some(checkpoint.map(Arc::new));
        self
    }

    pub fn path(&self) -> &std::path::Path {
        self.root.provenance_path()
    }

    pub fn established(&self) -> bool {
        self.root.is_established_workspace()
    }
}

/// A received workspace's checkpoint, in the creating run's admission and with its
/// retained bindings. The writer supplies the point and working directory.
pub struct ResolvedWorkspaceCheckpoint {
    pub(super) creator: String,
    pub(super) admitted: AdmittedWorkflow,
    pub(super) declaration: Arc<ValidatedWorkspaceRebuild>,
    pub(super) inputs: BTreeMap<String, WorkspaceRebuildInput>,
}

impl std::fmt::Debug for ResolvedWorkspaceCheckpoint {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ResolvedWorkspaceCheckpoint")
            .field("creator", &self.creator)
            .finish_non_exhaustive()
    }
}

/// The run directory that owns the workspaces established by steps and finalizers.
#[derive(Clone, Debug)]
pub struct StepWorkspaces {
    directory: Arc<OwnedFd>,
    path: PathBuf,
}

impl StepWorkspaces {
    pub fn new(directory: Arc<OwnedFd>, path: PathBuf) -> Self {
        Self { directory, path }
    }

    pub(super) fn validate(
        &self,
        execution_root: &AdmittedExecutionRoot,
    ) -> Result<(), LocalRunDirectoryError> {
        let directory = rustix::io::dup(&self.directory)
            .map_err(|_| LocalRunDirectoryError::ParentUnavailable)?;
        let run = AdmittedExecutionRoot::admit_workspace(self.path.clone(), directory)
            .map_err(|_| LocalRunDirectoryError::ParentUnavailable)?;
        if execution_root
            .contains_directory(&self.directory)
            .map_err(|_| LocalRunDirectoryError::ParentUnavailable)?
            || run
                .contains_directory(execution_root.directory())
                .map_err(|_| LocalRunDirectoryError::ParentUnavailable)?
        {
            return Err(LocalRunDirectoryError::ExecutionRootOverlap);
        }
        Ok(())
    }

    pub(super) fn establish(&self, step: &str) -> Result<(), WorkingDirectoryFailure> {
        let workspaces = create_or_open_directory(&self.directory, WORKSPACES_DIRECTORY)
            .map_err(|_| WorkingDirectoryFailure::Unavailable)?;
        establish_at(&workspaces, step).map_err(|_| WorkingDirectoryFailure::Unavailable)
    }

    pub(super) fn prepare_rebuild(&self) -> Result<RebuildWorkspaceDirectory<'_>, Errno> {
        let created_parent = match mkdirat(&self.directory, WORKSPACES_DIRECTORY, Mode::RWXU) {
            Ok(()) => true,
            Err(Errno::EXIST) => false,
            Err(error) => return Err(error),
        };
        let directory = owned_tree::open_directory_at(&self.directory, WORKSPACES_DIRECTORY);
        if directory.is_err()
            && created_parent
            && let Err(error) = remove_workspace_parent(&self.directory)
        {
            tracing::warn!(
                os_error = error.raw_os_error(),
                "workspace rebuild parent cleanup failed"
            );
        }
        Ok(RebuildWorkspaceDirectory {
            owner: self,
            directory: directory?,
            created_parent,
        })
    }

    pub(super) fn private_directory(&self) -> PathBuf {
        self.path.join(PRIVATE_DIRECTORY)
    }

    fn admit(&self, by: &str) -> Result<AdmittedExecutionRoot, WorkingDirectoryFailure> {
        let workspaces = open_directory_at(&self.directory, WORKSPACES_DIRECTORY)
            .map_err(|_| WorkingDirectoryFailure::Unavailable)?;
        let directory =
            open_directory_at(&workspaces, by).map_err(|_| WorkingDirectoryFailure::Unavailable)?;
        AdmittedExecutionRoot::admit_workspace(
            self.path.join(WORKSPACES_DIRECTORY).join(by),
            directory,
        )
        .map_err(|_| WorkingDirectoryFailure::Unavailable)
    }
}

fn establish_at(workspaces: &OwnedFd, step: &str) -> Result<(), RemovalError> {
    remove_tree_at(workspaces, step)?;
    Ok(mkdirat(workspaces, step, Mode::RWXU)?)
}

/// Tracks whether this rebuild created the parent directory and may remove it when empty.
pub(super) struct RebuildWorkspaceDirectory<'a> {
    owner: &'a StepWorkspaces,
    directory: OwnedFd,
    created_parent: bool,
}

impl RebuildWorkspaceDirectory<'_> {
    pub(super) fn establish(&self, step: &str) -> Result<(), RemovalError> {
        establish_at(&self.directory, step)
    }

    pub(super) fn remove(self, step: &str) -> Result<(), RemovalError> {
        remove_tree_at(&self.directory, step)?;
        if self.created_parent {
            remove_workspace_parent(&self.owner.directory)?;
        }
        Ok(())
    }
}

pub(super) fn remove_workspace_parent(run: &OwnedFd) -> Result<(), Errno> {
    match unlinkat(run, WORKSPACES_DIRECTORY, AtFlags::REMOVEDIR) {
        Ok(()) | Err(Errno::NOTEMPTY | Errno::EXIST | Errno::NOENT) => Ok(()),
        Err(error) => Err(error),
    }
}

/// Select a workspace without establishing it. Inheriting steps and handlers see the
/// directory as its establishing step left it.
pub(super) fn workspace_root(
    admitted: &AdmittedWorkflow,
    workspace: &StepWorkspace,
) -> Result<AdmittedExecutionRoot, WorkingDirectoryFailure> {
    match workspace {
        StepWorkspace::Starting => {
            if matches!(
                admitted.workflow().definition.scheduling,
                super::validated::Scheduling::Edges { .. }
            ) && let Some(workspaces) = admitted.step_workspaces()
                && let Some(root) = super::local_run::current_stage_workspace(&workspaces.path)
                    .map_err(|_| WorkingDirectoryFailure::Unavailable)?
            {
                return Ok(root);
            }
            Ok(admitted.execution().root_identity().clone())
        }
        StepWorkspace::Established { by } => admitted
            .step_workspaces()
            .ok_or(WorkingDirectoryFailure::Unavailable)?
            .admit(by),
    }
}
