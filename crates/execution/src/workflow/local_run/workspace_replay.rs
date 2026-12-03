use super::*;
use crate::workflow::{continuation, workspace_snapshot::WorkspaceReplaySource};

pub(super) const SOURCES_DIRECTORY: &str = "workspace-sources";
const REPLAY_PREFIX: &str = ".workspace-replay-";
const ROOT: &str = "root";
const MAXIMUM_SOURCE_BYTES: u64 = 512;

/// Whether `name`, an entry beside a run's directory, is a replay root `materialize`
/// published there, which is no run.
pub(super) fn is_replay_checkout(name: &std::ffi::OsStr) -> bool {
    name.as_encoded_bytes()
        .starts_with(REPLAY_PREFIX.as_bytes())
}

pub(super) fn needs_source(
    workflow: &ResolvedWorkflow,
    selected: impl Iterator<Item = impl AsRef<str>> + Clone,
    source_tree: Option<&Path>,
) -> bool {
    let definition = &workflow.definition;
    continuation::uses_git_capture(definition, selected.clone())
        || continuation::uses_shared_root(definition, selected, source_tree)
}

pub(super) fn retain_source(
    root: &OwnedFd,
    private: &OwnedFd,
    admitted: &AdmittedWorkflow,
    child: bool,
    attempt: &LocalAttemptV1,
) -> Result<(), LocalRunDirectoryError> {
    let execution_root = admitted.execution().root_identity();
    let source = if child {
        // A child may be retried directly. Prove its own empty entry without
        // inspecting the Git checkout shared by a parent and its children.
        WorkspaceReplaySource::capture_empty(execution_root)
    } else {
        let workflow = admitted.workflow();
        let source_tree = admitted
            .tree()
            .map(|_| file_locator(root, WORKFLOW_DIRECTORY).join(WORKFLOW_TREE_DIRECTORY));
        // An unsupported start can still run. Replay may need the original files later.
        needs_source(
            workflow,
            workflow.definition.steps.keys(),
            source_tree.as_deref(),
        )
        .then(|| WorkspaceReplaySource::capture(execution_root))
        .flatten()
    };
    if let Some(source) = source {
        let sources = create_or_open_directory(private, SOURCES_DIRECTORY)?;
        write_source(private, &sources, &attempt.attempt_id, &source)?;
    }
    Ok(())
}

impl LocalAttemptOwner {
    /// A local handover supplies the files that started the current replay walk.
    /// Before any step starts, remember a verified source when its proof was absent.
    pub fn retain_handover_source(
        &self,
        admitted: &AdmittedWorkflow,
    ) -> Result<(), LocalRunDirectoryError> {
        let lock = self
            .lock
            .as_ref()
            .ok_or(LocalRunDirectoryError::StateInvalid)?;
        verify_retry_lock_identity(&self.state.root, lock)?;
        let state = lock_state(&self.state.current)?;
        let current = current_attempt(&state)?;
        if current.attempt_number != self.attempt_number
            || current.state != AttemptStateV1::Created
            || Path::new(&current.execution_root) != admitted.execution().root()
        {
            return Err(LocalRunDirectoryError::StateConflict);
        }
        let start = state.workspace_source_attempt()?;
        let Some(source) = WorkspaceReplaySource::capture(admitted.execution().root_identity())
        else {
            return Ok(());
        };
        let private = &self.state.private;
        let sources = create_or_open_directory(private, SOURCES_DIRECTORY)?;
        // Keep the proof of the starting files if this home still has it.
        match statat(&sources, &start.attempt_id, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(_) => Ok(()),
            Err(Errno::NOENT) => write_source(private, &sources, &start.attempt_id, &source),
            Err(error) => Err(file_error(
                &sources,
                &start.attempt_id,
                "inspect workspace replay source",
                error,
            )),
        }
    }
}

fn write_source(
    private: &OwnedFd,
    sources: &OwnedFd,
    attempt_id: &str,
    source: &WorkspaceReplaySource,
) -> Result<(), LocalRunDirectoryError> {
    write_new_immutable_file(sources, attempt_id, &encode_json(source)?)?;
    sync_directory(sources)?;
    sync_directory(private)
}

pub(super) fn materialize(
    pending: &PendingLocalContinuation,
    needs_starting_source: bool,
) -> Result<Option<PathBuf>, LocalRunDirectoryError> {
    verify_retry_lock_identity(&pending.root, &pending.lock)?;
    let start = pending.state.workspace_source_attempt()?;
    let source = if needs_starting_source {
        let private = open_directory_at(&pending.root, PRIVATE_DIRECTORY)?;
        let Some(sources) = open_optional_directory(&private, SOURCES_DIRECTORY)? else {
            return Ok(None);
        };
        let source = read_regular_file_bounded(&sources, &start.attempt_id, MAXIMUM_SOURCE_BYTES)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<WorkspaceReplaySource>(&bytes).ok());
        let Some(source) = source else {
            return Ok(None);
        };
        Some(source)
    } else {
        None
    };
    let (owner_path, owner) = replay_owner(pending)?;
    let parent_path = owner_path
        .parent()
        .ok_or(LocalRunDirectoryError::InvalidPath)?;
    let run_name = owner_path
        .file_name()
        .ok_or(LocalRunDirectoryError::InvalidPath)?;
    let parent = open_directory_path(parent_path)
        .map_err(|source| path_error(parent_path.to_owned(), "open replay parent", source))?;

    let verify_parent = || {
        let rebound = open_directory_path(parent_path)
            .map_err(|source| path_error(parent_path.to_owned(), "reopen replay parent", source))?;
        let current = open_directory_at(&parent, run_name)?;
        let (_, continuing) = open_run_root(&pending.normalized)?;
        if !same_file(&parent, &rebound)
            .map_err(|source| path_error(parent_path.to_owned(), "verify replay parent", source))?
            || !same_file(&owner, &current)
                .map_err(|source| file_error(&parent, run_name, "verify replay parent", source))?
            || !same_file(&pending.root, &continuing)
                .map_err(|source| file_error(&continuing, ".", "verify continuing run", source))?
        {
            return Err(LocalRunDirectoryError::ParentUnavailable);
        }
        Ok(())
    };
    verify_parent()?;

    let name = format!("{REPLAY_PREFIX}{}", generate_uuid()?);
    let replay_path = parent_path.join(&name).join(ROOT);
    if pending
        .state
        .attempts
        .iter()
        .any(|attempt| paths_overlap(&replay_path, Path::new(&attempt.execution_root)))
    {
        return Err(LocalRunDirectoryError::ExecutionRootOverlap);
    }
    let (staging_name, root) = create_staging_root(&parent, REPLAY_PREFIX, STAGING_ATTEMPTS)
        .map_err(|()| LocalRunDirectoryError::StagingUnavailable)?;
    let staging = InitialStaging {
        parent: &parent,
        name: staging_name,
        root,
        committed: false,
    };
    mkdir(&staging.root, ROOT)?;
    if let Some(source) = source {
        let directory = open_directory_at(&staging.root, ROOT)?;
        let staging_path = file_locator(&staging.root, ROOT);
        let roots = pending
            .state
            .replay_attempts()
            .iter()
            .map(|attempt| Path::new(&attempt.execution_root));
        if source
            .materialize(roots, &staging_path, &directory)
            .is_none()
        {
            return Ok(None);
        }
    }
    verify_parent()?;
    verify_retry_lock_identity(&pending.root, &pending.lock)?;
    publish_replay_root(staging, &name)?;
    Ok(Some(replay_path))
}

/// Put an independently repaired child checkout outside the owning run, where its
/// parent can use it after adoption without overlapping the run record.
fn replay_owner(
    pending: &PendingLocalContinuation,
) -> Result<(PathBuf, OwnedFd), LocalRunDirectoryError> {
    let (mut path, mut root) = open_run_root(&pending.normalized)?;
    let mut record = read_optional_run_record(&root)?;
    while let Some(parent) = record.and_then(|record| record.parent) {
        let depth = if parent.item.is_some() { 4 } else { 3 };
        let owner_path = path
            .ancestors()
            .nth(depth)
            .ok_or(LocalRunDirectoryError::InvalidPath)?;
        let locator = path
            .strip_prefix(owner_path)
            .ok()
            .and_then(Path::to_str)
            .ok_or(LocalRunDirectoryError::InvalidPath)?;
        if canonical_child(
            &parent.step,
            parent.item,
            &locator.split('/').collect::<Vec<_>>(),
        ) != Some(depth)
        {
            return Err(LocalRunDirectoryError::ParentUnavailable);
        }
        let (owner_path, owner_root) = open_run_root(owner_path)?;
        let owner = read_run_record(&owner_root)?;
        if owner.id != parent.run {
            return Err(LocalRunDirectoryError::ParentUnavailable);
        }
        path = owner_path;
        root = owner_root;
        record = Some(owner);
    }
    Ok((path, root))
}

fn publish_replay_root(
    mut staging: InitialStaging<'_>,
    name: &str,
) -> Result<(), LocalRunDirectoryError> {
    // The staged root and its metadata are on this filesystem. Flush them before
    // publishing the directory.
    #[cfg(target_os = "linux")]
    rustix::fs::syncfs(&staging.root)
        .map_err(|source| file_error(&staging.root, ".", "sync replay root", source))?;
    #[cfg(not(target_os = "linux"))]
    sync_directory(&staging.root)?;
    renameat_with(
        staging.parent,
        staging.name.as_ref(),
        staging.parent,
        name,
        RenameFlags::NOREPLACE,
    )
    .map_err(|source| file_error(staging.parent, name, "publish replay root", source))?;
    staging.committed = true;
    sync_directory(staging.parent)
}
