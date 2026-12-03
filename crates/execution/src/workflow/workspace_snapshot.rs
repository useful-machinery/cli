use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::{self, Read};
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use ring::digest::{Algorithm, Context, SHA1_FOR_LEGACY_USE_ONLY, SHA256};
use rustix::fs::{
    AtFlags, Dir, FileType, Mode, OFlags, RawMode, Stat, fchmod, fstat, openat, readlinkat, statat,
};
use rustix::io::dup;
use serde::{Deserialize, Serialize};

use super::execution_root::AdmittedExecutionRoot;
use super::git_capture::{EXECUTION_ROOT_GIT_ARGUMENTS, EXECUTION_ROOT_GIT_ENVIRONMENT};
use super::private_staging::open_directory_path;
use super::schema_common::{is_lowercase_hex, lowercase_hex, utc_timestamp};
use crate::process::{CommandProbeError, CommandRequest, CommandRunner, SystemCommandRunner};

pub(super) const WORKSPACE_SNAPSHOT_ALGORITHM: &str = "git_worktree_sha256_v1";
const SNAPSHOT_DOMAIN: &[u8] = b"scherzo-workspace-snapshot\0git_worktree_sha256_v1\0";
const GIT_TIMEOUT: Duration = Duration::from_secs(30);
const MAXIMUM_GIT_OUTPUT_BYTES: usize = 64 * 1024 * 1024;
const MAXIMUM_ENTRIES: usize = 1_000_000;
const MAXIMUM_CONTENT_BYTES: u64 = 4 * 1024 * 1024 * 1024;
const FILE_BUFFER_BYTES: usize = 64 * 1024;

const MAXIMUM_SOURCE_ENTRIES: usize = 32_768;
const MAXIMUM_SOURCE_DEPTH: usize = 64;
const MAXIMUM_SOURCE_BYTES: u64 = 256 * 1024 * 1024;

fn workspace_changed() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "workspace changed during observation",
    )
}

fn workspace_limit() -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        "workspace exceeds observation limits",
    )
}

const ENTRY_DIRECTORY_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);

/// Verify the starting files against Git and collect their reproducible permissions.
struct GitCheckoutVerifier<'a> {
    tree: &'a ReplayTree,
    entries: usize,
    content_bytes: u64,
    permissions: GitCheckoutPermissions,
}

impl GitCheckoutVerifier<'_> {
    fn directory(
        &mut self,
        directory: &OwnedFd,
        before: &Stat,
        relative: &Path,
        depth: usize,
    ) -> io::Result<()> {
        if depth == MAXIMUM_SOURCE_DEPTH {
            return Err(workspace_limit());
        }
        let mut names = BTreeSet::new();
        for entry in Dir::read_from(directory)? {
            let entry = entry?;
            let name = entry.file_name();
            if matches!(name.to_bytes(), b"." | b"..") {
                continue;
            }
            if depth == 0 && name.to_bytes() == b".git" {
                continue;
            }
            self.entries += 1;
            if self.entries > MAXIMUM_SOURCE_ENTRIES {
                return Err(workspace_limit());
            }
            names.insert(name.to_owned());
        }
        for name in names {
            let entry = statat(directory, &name, AtFlags::SYMLINK_NOFOLLOW)?;
            if entry.st_dev != before.st_dev {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "workspace crosses a filesystem boundary",
                ));
            }
            let kind = FileType::from_raw_mode(entry.st_mode);
            let path = relative.join(OsStr::from_bytes(name.to_bytes()));
            let blob = self
                .tree
                .match_entry(&path, &entry, &mut self.permissions)?;
            match kind {
                FileType::Directory => {
                    let child = openat(directory, &name, ENTRY_DIRECTORY_FLAGS, Mode::empty())?;
                    if !stable_metadata(&entry, &fstat(&child)?) {
                        return Err(workspace_changed());
                    }
                    self.directory(&child, &entry, &path, depth + 1)?;
                }
                FileType::RegularFile => self.file(
                    directory,
                    &name,
                    &entry,
                    blob.ok_or_else(workspace_changed)?,
                )?,
                FileType::Symlink => {
                    let target = readlinkat(directory, &name, Vec::new())?;
                    let target = target.as_bytes();
                    let size = u64::try_from(target.len()).map_err(|_| workspace_limit())?;
                    self.count_bytes(size)?;
                    if !replayable_symlink(target, depth) {
                        return Err(workspace_changed());
                    }
                    let blob = blob.ok_or_else(workspace_changed)?;
                    let mut digest = blob.digest(size);
                    digest.update(target);
                    blob.verify(digest)?;
                }
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::Unsupported,
                        "workspace entry is not a file, directory or symlink",
                    ));
                }
            }
            let after = statat(directory, &name, AtFlags::SYMLINK_NOFOLLOW)?;
            if !stable_metadata(&entry, &after) {
                return Err(workspace_changed());
            }
        }
        if !stable_metadata(before, &fstat(directory)?) {
            return Err(workspace_changed());
        }
        Ok(())
    }

    fn file(
        &mut self,
        directory: &OwnedFd,
        name: &rustix::ffi::CStr,
        before: &Stat,
        blob: ReplayBlob<'_>,
    ) -> io::Result<()> {
        let size = u64::try_from(before.st_size).map_err(|_| workspace_limit())?;
        self.count_bytes(size)?;
        let descriptor = openat(
            directory,
            name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        if !stable_metadata(before, &fstat(&descriptor)?) {
            return Err(workspace_changed());
        }
        let mut file = File::from(descriptor);
        let mut digest = blob.digest(size);
        stream_file_contents(&mut file, size, &mut digest)?;
        blob.verify(digest)?;
        if !stable_metadata(before, &fstat(&file)?) {
            return Err(workspace_changed());
        }
        Ok(())
    }

    fn count_bytes(&mut self, bytes: u64) -> io::Result<()> {
        self.content_bytes = self
            .content_bytes
            .checked_add(bytes)
            .ok_or_else(workspace_limit)?;
        if self.content_bytes > MAXIMUM_SOURCE_BYTES {
            return Err(workspace_limit());
        }
        Ok(())
    }
}

fn replayable_symlink(target: &[u8], depth: usize) -> bool {
    let mut parts = Path::new(OsStr::from_bytes(target)).components().peekable();
    let mut parents = 0;
    while parts.next_if_eq(&Component::ParentDir).is_some() {
        parents += 1;
    }
    // A later parent component could step outside the tree after following another link.
    parents <= depth
        && parts.all(|part| match part {
            Component::Normal(name) => !name.as_bytes().eq_ignore_ascii_case(b".git"),
            Component::CurDir => true,
            _ => false,
        })
}

/// Private metadata for a reproducible local starting tree.
#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum WorkspaceReplaySource {
    Empty {
        root_mode: rustix::fs::RawMode,
    },
    // The pinned commit can come from any recorded root in this walk.
    Git {
        commit: String,
        root_mode: rustix::fs::RawMode,
        permissions: GitCheckoutPermissions,
    },
}

impl WorkspaceReplaySource {
    pub(super) fn capture(source: &AdmittedExecutionRoot) -> Option<Self> {
        Self::capture_start(source, true)
    }

    pub(super) fn capture_empty(source: &AdmittedExecutionRoot) -> Option<Self> {
        Self::capture_start(source, false)
    }

    fn capture_start(source: &AdmittedExecutionRoot, allow_git: bool) -> Option<Self> {
        let directory = openat(
            source.directory(),
            ".",
            ENTRY_DIRECTORY_FLAGS,
            Mode::empty(),
        )
        .ok()?;
        let metadata = fstat(&directory).ok()?;
        let root_mode = metadata.st_mode & 0o7777;
        if root_mode & 0o700 != 0o700 || !source.pathname_is_bound() {
            return None;
        }
        if directory_is_empty(&directory, &metadata).ok()? {
            return source
                .pathname_is_bound()
                .then_some(Self::Empty { root_mode });
        }
        if !allow_git {
            return None;
        }
        let path = source.provenance_path();
        replay_objects(path)?;
        if replay_git(path, &["rev-parse", "--show-toplevel"])?.strip_suffix(b"\n")?
            != path.as_os_str().as_bytes()
            || replay_git(path, &["rev-parse", "--is-shallow-repository"])? != b"false\n"
        {
            return None;
        }
        let commit = replay_head(path)?;
        let tree = ReplayTree::read(path, &commit)?;
        let permissions = tree.verify_checkout(&directory).ok()?;
        if !tree.matches_index(path)
            || replay_head(path)? != commit
            || fstat(&directory).ok()?.st_mode & 0o7777 != root_mode
            || !source.pathname_is_bound()
        {
            return None;
        }
        Some(Self::Git {
            commit,
            root_mode,
            permissions,
        })
    }

    pub(super) fn materialize<'a>(
        &self,
        sources: impl IntoIterator<Item = &'a Path>,
        path: &Path,
        directory: &OwnedFd,
    ) -> Option<()> {
        match self {
            Self::Empty { root_mode } => {
                if root_mode & !0o7777 != 0 || root_mode & 0o700 != 0o700 {
                    return None;
                }
                rustix::fs::fchmod(directory, Mode::from_raw_mode(*root_mode)).ok()?;
                let metadata = fstat(directory).ok()?;
                (metadata.st_mode & 0o7777 == *root_mode
                    && directory_is_empty(directory, &metadata).ok()?)
                .then_some(())
            }
            Self::Git {
                commit,
                root_mode,
                permissions,
            } => checkout_replay_commit(sources, path, directory, commit, *root_mode, permissions),
        }
    }
}

fn directory_is_empty(directory: &OwnedFd, before: &Stat) -> io::Result<bool> {
    for entry in Dir::read_from(directory)? {
        if !matches!(entry?.file_name().to_bytes(), b"." | b"..") {
            return Ok(false);
        }
    }
    if !stable_metadata(before, &fstat(directory)?) {
        return Err(workspace_changed());
    }
    Ok(true)
}

fn checkout_replay_commit<'a>(
    sources: impl IntoIterator<Item = &'a Path>,
    path: &Path,
    directory: &OwnedFd,
    commit: &str,
    root_mode: rustix::fs::RawMode,
    permissions: &GitCheckoutPermissions,
) -> Option<()> {
    let format = match commit.len() {
        40 => "--object-format=sha1",
        64 => "--object-format=sha256",
        _ => return None,
    };
    if !valid_commit(commit) || root_mode & !0o7777 != 0 || root_mode & 0o700 != 0o700 {
        return None;
    }
    // Git runs against the new metadata only. The source object store is a
    // read-only alternate until the checkout owns the objects it needs.
    replay_git(path, &["init", "--quiet", "--template=", format])?;
    let alternate = path.join(".git/objects/info/alternates");
    let tree = sources
        .into_iter()
        .filter_map(replay_objects)
        .find_map(|objects| {
            let objects = objects.as_os_str().as_bytes();
            if objects.contains(&b'\n') || objects.contains(&b'\r') {
                return None;
            }
            let mut alternate_path = objects.to_vec();
            alternate_path.push(b'\n');
            std::fs::write(&alternate, alternate_path).ok()?;
            ReplayTree::read(path, commit)
        })?;
    replay_git(
        path,
        &[
            "checkout",
            "--quiet",
            "--detach",
            "--no-recurse-submodules",
            commit,
        ],
    )?;
    tree.restore_permissions(directory, permissions)?;
    fchmod(directory, Mode::from_raw_mode(root_mode)).ok()?;
    if fstat(directory).ok()?.st_mode & 0o7777 != root_mode
        || &tree.verify_checkout(directory).ok()? != permissions
        || !tree.matches_index(path)
    {
        return None;
    }
    replay_git(path, &["repack", "-a", "-q"])?;
    std::fs::remove_file(alternate).ok()?;
    (replay_head(path)? == commit).then_some(())
}

fn replay_objects(root: &Path) -> Option<PathBuf> {
    if std::fs::canonicalize(root).ok()? != root {
        return None;
    }
    let root_dir = open_directory_path(root).ok()?;
    let git = openat(root_dir, ".git", ENTRY_DIRECTORY_FLAGS, Mode::empty()).ok()?;
    for name in ["commondir", "gitdir"] {
        if !statat(&git, name, AtFlags::SYMLINK_NOFOLLOW)
            .is_err_and(|error| error == rustix::io::Errno::NOENT)
        {
            return None;
        }
    }
    let objects = openat(&git, "objects", ENTRY_DIRECTORY_FLAGS, Mode::empty()).ok()?;
    let info = openat(&objects, "info", ENTRY_DIRECTORY_FLAGS, Mode::empty()).ok()?;
    for name in ["alternates", "http-alternates"] {
        if !statat(&info, name, AtFlags::SYMLINK_NOFOLLOW)
            .is_err_and(|error| error == rustix::io::Errno::NOENT)
        {
            return None;
        }
    }
    Some(root.join(".git/objects"))
}

fn replay_git(root: &Path, args: &[&str]) -> Option<Vec<u8>> {
    let mut arguments = vec![
        "-c",
        "core.hooksPath=/dev/null",
        "-c",
        "core.attributesFile=/dev/null",
        "-c",
        "core.autocrlf=false",
    ];
    arguments.extend_from_slice(args);
    let output = run_git(&SystemCommandRunner, root, &arguments).ok()?;
    output.success.then_some(output.stdout)
}

fn replay_head(root: &Path) -> Option<String> {
    let commit = replay_git(root, &["rev-parse", "--verify", "HEAD^{commit}"])?;
    let commit = std::str::from_utf8(commit.strip_suffix(b"\n")?).ok()?;
    valid_commit(commit).then(|| commit.to_owned())
}

fn valid_commit(commit: &str) -> bool {
    matches!(commit.len(), 40 | 64) && is_lowercase_hex(commit, commit.len())
}

/// Git records the executable bit. Keep the other ordinary POSIX bits locally when
/// entries of the same kind agree, independently of the umask used for a later checkout.
pub(super) type GitCheckoutPermissions = BTreeMap<GitPermissionKind, RawMode>;

#[derive(Clone, Copy, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum GitPermissionKind {
    Directory,
    Regular,
    Executable,
    Symlink,
}

impl GitPermissionKind {
    fn from_tree_mode(mode: &[u8]) -> Option<Self> {
        match mode {
            b"040000" => Some(Self::Directory),
            b"100644" => Some(Self::Regular),
            b"100755" => Some(Self::Executable),
            b"120000" => Some(Self::Symlink),
            _ => None,
        }
    }

    fn matches_entry(self, stat: &Stat) -> bool {
        match (self, FileType::from_raw_mode(stat.st_mode)) {
            (Self::Directory, FileType::Directory) => true,
            (Self::Symlink, FileType::Symlink) => stat.st_nlink == 1,
            (Self::Regular | Self::Executable, FileType::RegularFile) => stat.st_nlink == 1,
            _ => false,
        }
    }

    fn supports(self, mode: RawMode) -> bool {
        mode & !0o777 == 0
            && match self {
                Self::Directory | Self::Symlink => true,
                Self::Regular => mode & 0o111 == 0,
                Self::Executable => mode & 0o100 != 0,
            }
    }
}

struct ReplayTree {
    entries: BTreeMap<Vec<u8>, (Vec<u8>, Vec<u8>)>,
    algorithm: &'static Algorithm,
}

impl ReplayTree {
    fn read(root: &Path, commit: &str) -> Option<Self> {
        let bytes = replay_git(root, &["ls-tree", "-rtz", "--full-tree", commit])?;
        let mut entries = BTreeMap::new();
        for line in nul_entries(&bytes).ok()? {
            let tab = line.iter().position(|&byte| byte == b'\t')?;
            let [mode, _, oid] = line[..tab].split(|&byte| byte == b' ').collect::<Vec<_>>()[..]
            else {
                return None;
            };
            let path = &line[tab + 1..];
            validate_relative_path(path).ok()?;
            if path
                .split(|&byte| byte == b'/')
                .any(|part| part.eq_ignore_ascii_case(b".git"))
                || !matches!(mode, b"040000" | b"100644" | b"100755" | b"120000")
                || !is_lowercase_hex(std::str::from_utf8(oid).ok()?, commit.len())
                || entries.len() == MAXIMUM_SOURCE_ENTRIES
                || entries
                    .insert(path.to_vec(), (mode.to_vec(), oid.to_vec()))
                    .is_some()
            {
                return None;
            }
        }
        let algorithm = if commit.len() == 40 {
            &SHA1_FOR_LEGACY_USE_ONLY
        } else {
            &SHA256
        };
        Some(Self { entries, algorithm })
    }

    fn match_entry(
        &self,
        path: &Path,
        stat: &Stat,
        permissions: &mut GitCheckoutPermissions,
    ) -> io::Result<Option<ReplayBlob<'_>>> {
        let (mode, oid) = self
            .entries
            .get(path.as_os_str().as_bytes())
            .ok_or_else(workspace_changed)?;
        let class = GitPermissionKind::from_tree_mode(mode).ok_or_else(workspace_changed)?;
        let permission = stat.st_mode & 0o7777;
        if !class.matches_entry(stat)
            || !class.supports(permission)
            || permissions
                .insert(class, permission)
                .is_some_and(|previous| previous != permission)
        {
            return Err(workspace_changed());
        }
        if class == GitPermissionKind::Directory {
            return Ok(None);
        }
        Ok(Some(ReplayBlob {
            oid,
            algorithm: self.algorithm,
        }))
    }

    fn matches_index(&self, root: &Path) -> bool {
        let Some(index) = replay_git(root, &["ls-files", "--cached", "--stage", "-z"])
            .and_then(|output| parse_staged_entries(&output).ok())
        else {
            return false;
        };
        let files = self
            .entries
            .iter()
            .filter(|(_, (mode, _))| mode != b"040000");
        files.clone().count() == index.len()
            && files
                .zip(index)
                .all(|((path, (mode, oid)), (staged_path, facts))| {
                    path == &staged_path
                        && facts == [mode.as_slice(), b" ", oid.as_slice(), b" 0"].concat()
                })
    }

    fn restore_permissions(
        &self,
        directory: &OwnedFd,
        permissions: &GitCheckoutPermissions,
    ) -> Option<()> {
        let device = fstat(directory).ok()?.st_dev;
        for (path, (mode, _)) in &self.entries {
            let class = GitPermissionKind::from_tree_mode(mode)?;
            let permission = *permissions.get(&class)?;
            let (parent, name) = open_parent(directory, path).ok()??;
            let stat = statat(&parent, name, AtFlags::SYMLINK_NOFOLLOW).ok()?;
            if stat.st_dev != device || !class.matches_entry(&stat) || !class.supports(permission) {
                return None;
            }
            if stat.st_mode & 0o7777 == permission {
                continue;
            }
            let mode = Mode::from_raw_mode(permission);
            if class == GitPermissionKind::Symlink {
                rustix::fs::chmodat(&parent, name, mode, AtFlags::SYMLINK_NOFOLLOW).ok()?;
            } else {
                let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
                let entry = openat(&parent, name, flags, Mode::empty()).ok()?;
                if !stable_metadata(&stat, &fstat(&entry).ok()?) {
                    return None;
                }
                fchmod(&entry, mode).ok()?;
            }
        }
        Some(())
    }

    fn verify_checkout(&self, directory: &OwnedFd) -> io::Result<GitCheckoutPermissions> {
        let mut verifier = GitCheckoutVerifier {
            tree: self,
            entries: 0,
            content_bytes: 0,
            permissions: BTreeMap::new(),
        };
        verifier.directory(directory, &fstat(directory)?, Path::new(""), 0)?;
        if verifier.entries != self.entries.len() {
            return Err(workspace_changed());
        }
        Ok(verifier.permissions)
    }
}

struct ReplayBlob<'a> {
    oid: &'a [u8],
    algorithm: &'static Algorithm,
}

impl ReplayBlob<'_> {
    fn digest(&self, size: u64) -> Context {
        let mut digest = Context::new(self.algorithm);
        digest.update(format!("blob {size}\0").as_bytes());
        digest
    }

    fn verify(&self, digest: Context) -> io::Result<()> {
        if lowercase_hex(digest.finish().as_ref()).as_bytes() == self.oid {
            Ok(())
        } else {
            Err(workspace_changed())
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum WorkspaceSnapshotSettlementV1 {
    Engine,
    AbandonmentRecovery,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum WorkspaceSnapshotUnavailableReasonV1 {
    GitUnavailable,
    GitOutputLimitExceeded,
    NotWorkTree,
    ExecutionRootNotWorkTreeRoot,
    EntryLimitExceeded,
    ContentLimitExceeded,
    Gitlink,
    UnsupportedEntry,
    IoUnavailable,
    MutationAroundRead,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct WorkspaceSnapshotV1 {
    pub(super) algorithm: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) value: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) taken_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) unavailable: Option<WorkspaceSnapshotUnavailableReasonV1>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) settled_by: Option<WorkspaceSnapshotSettlementV1>,
}

impl WorkspaceSnapshotV1 {
    pub(super) fn validate(&self, settlement: bool) -> bool {
        let available = self
            .value
            .as_deref()
            .is_some_and(|value| is_lowercase_hex(value, 64))
            && self.taken_at.as_deref().is_some_and(|value| {
                super::schema_common::parse_canonical_utc_timestamp(value).is_some()
            })
            && self.unavailable.is_none();
        let unavailable =
            self.value.is_none() && self.taken_at.is_none() && self.unavailable.is_some();
        self.algorithm == WORKSPACE_SNAPSHOT_ALGORITHM
            && (available || unavailable)
            && (self.settled_by.is_some() == settlement)
    }

    fn unavailable(
        reason: WorkspaceSnapshotUnavailableReasonV1,
        settled_by: Option<WorkspaceSnapshotSettlementV1>,
    ) -> Self {
        Self {
            algorithm: WORKSPACE_SNAPSHOT_ALGORITHM.to_owned(),
            value: None,
            taken_at: None,
            unavailable: Some(reason),
            settled_by,
        }
    }
}

/// Cloud preparation runs on the runner's blocking preparation worker, after
/// the retained directory is claimed and before any replacement source or
/// credential helper is installed. An unavailable snapshot is evidence, not
/// permission to substitute a null snapshot.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CloudContinuationSnapshot {
    pub start_snapshot: serde_json::Value,
    pub modified: serde_json::Value,
}

pub fn capture_cloud_continuation_snapshot(
    execution_root: &Path,
    prior_settlement: Option<&serde_json::Value>,
) -> Result<CloudContinuationSnapshot, serde_json::Error> {
    let start = capture_start_snapshot(execution_root);
    let previous = prior_settlement.and_then(|value| {
        serde_json::from_value::<WorkspaceSnapshotV1>(value.clone())
            .ok()
            .filter(|snapshot| snapshot.validate(true))
    });
    let modified =
        compare_continuation_snapshots(execution_root, execution_root, &start, previous.as_ref());
    Ok(CloudContinuationSnapshot {
        start_snapshot: serde_json::to_value(start)?,
        modified: serde_json::to_value(modified)?,
    })
}

/// The execution owner records its own post-finalization snapshot even when
/// portable publication fails. Snapshotting runs on a blocking worker.
pub fn capture_cloud_settlement_snapshot(
    execution_root: &Path,
) -> Result<serde_json::Value, serde_json::Error> {
    serde_json::to_value(capture_settlement_snapshot(
        execution_root,
        WorkspaceSnapshotSettlementV1::Engine,
    ))
}

pub(super) fn capture_start_snapshot(execution_root: &Path) -> WorkspaceSnapshotV1 {
    capture_with(
        execution_root,
        None,
        &SystemCommandRunner,
        &mut NoopSnapshotObserver,
    )
}

pub(super) fn compare_continuation_snapshots(
    execution_root: &Path,
    prior_execution_root: &Path,
    start: &WorkspaceSnapshotV1,
    settlement: Option<&WorkspaceSnapshotV1>,
) -> super::publication::WorkspaceModifiedV1 {
    use super::publication::{WorkspaceModifiedUnknownV1, WorkspaceModifiedV1};
    let Some(previous) = settlement else {
        return WorkspaceModifiedV1::Unknown(WorkspaceModifiedUnknownV1::Unknown);
    };
    match (&start.value, &previous.value) {
        (Some(current), Some(prior))
            if execution_root == prior_execution_root
                && start.validate(false)
                && previous.validate(true)
                && start.algorithm == previous.algorithm
                && previous.settled_by == Some(WorkspaceSnapshotSettlementV1::Engine) =>
        {
            WorkspaceModifiedV1::Known(current != prior)
        }
        _ => WorkspaceModifiedV1::Unknown(WorkspaceModifiedUnknownV1::Unknown),
    }
}

pub(super) fn capture_settlement_snapshot(
    execution_root: &Path,
    settled_by: WorkspaceSnapshotSettlementV1,
) -> WorkspaceSnapshotV1 {
    capture_with(
        execution_root,
        Some(settled_by),
        &SystemCommandRunner,
        &mut NoopSnapshotObserver,
    )
}

trait SnapshotObserver {
    fn enumerated(&mut self, _paths: &[Vec<u8>]) {}
    fn content_read(&mut self, _path: &[u8]) {}
}

struct NoopSnapshotObserver;

impl SnapshotObserver for NoopSnapshotObserver {}

fn capture_with(
    execution_root: &Path,
    settled_by: Option<WorkspaceSnapshotSettlementV1>,
    runner: &impl CommandRunner,
    observer: &mut impl SnapshotObserver,
) -> WorkspaceSnapshotV1 {
    let result = capture_digest(execution_root, runner, observer);
    match result {
        Ok(value) => {
            let taken_at = utc_timestamp(useful_support::utc_now()).ok();
            match taken_at {
                Some(taken_at) => WorkspaceSnapshotV1 {
                    algorithm: WORKSPACE_SNAPSHOT_ALGORITHM.to_owned(),
                    value: Some(value),
                    taken_at: Some(taken_at),
                    unavailable: None,
                    settled_by,
                },
                None => WorkspaceSnapshotV1::unavailable(
                    WorkspaceSnapshotUnavailableReasonV1::IoUnavailable,
                    settled_by,
                ),
            }
        }
        Err(reason) => WorkspaceSnapshotV1::unavailable(reason, settled_by),
    }
}

fn capture_digest(
    execution_root: &Path,
    runner: &impl CommandRunner,
    observer: &mut impl SnapshotObserver,
) -> Result<String, WorkspaceSnapshotUnavailableReasonV1> {
    let canonical_root = std::fs::canonicalize(execution_root)
        .map_err(|_| WorkspaceSnapshotUnavailableReasonV1::IoUnavailable)?;
    let repository = run_git(runner, &canonical_root, &["rev-parse", "--show-toplevel"])?;
    if !repository.success {
        return Err(WorkspaceSnapshotUnavailableReasonV1::NotWorkTree);
    }
    let repository_root = repository
        .stdout
        .strip_suffix(b"\n")
        .and_then(|bytes| std::str::from_utf8(bytes).ok())
        .ok_or(WorkspaceSnapshotUnavailableReasonV1::GitUnavailable)?;
    let repository_root = std::fs::canonicalize(repository_root)
        .map_err(|_| WorkspaceSnapshotUnavailableReasonV1::GitUnavailable)?;
    if repository_root != canonical_root {
        return Err(WorkspaceSnapshotUnavailableReasonV1::ExecutionRootNotWorkTreeRoot);
    }

    let first = observe_entries(runner, &canonical_root)?;
    observer.enumerated(&first.paths);

    let root = open_directory_path(&canonical_root)
        .map_err(|_| WorkspaceSnapshotUnavailableReasonV1::IoUnavailable)?;
    let first_digest = hash_entries(&root, &first.paths, &first.tracked, observer)?;
    let second = observe_entries(runner, &canonical_root)?;
    if first != second {
        return Err(WorkspaceSnapshotUnavailableReasonV1::MutationAroundRead);
    }
    let second_digest = hash_entries(&root, &second.paths, &second.tracked, observer)?;
    let third = observe_entries(runner, &canonical_root)?;
    if second != third || first_digest != second_digest {
        return Err(WorkspaceSnapshotUnavailableReasonV1::MutationAroundRead);
    }
    Ok(second_digest)
}

#[derive(Eq, PartialEq)]
struct EntryObservation {
    tracked: BTreeMap<Vec<u8>, Vec<u8>>,
    paths: Vec<Vec<u8>>,
}

fn observe_entries(
    runner: &impl CommandRunner,
    root: &Path,
) -> Result<EntryObservation, WorkspaceSnapshotUnavailableReasonV1> {
    let paths = enumerate_paths(runner, root)?;
    let staged = run_git(runner, root, &["ls-files", "--cached", "--stage", "-z"])?;
    if !staged.success {
        return Err(WorkspaceSnapshotUnavailableReasonV1::GitUnavailable);
    }
    let tracked = parse_staged_entries(&staged.stdout)?;
    Ok(EntryObservation { tracked, paths })
}

fn hash_entries(
    root: &OwnedFd,
    paths: &[Vec<u8>],
    tracked: &BTreeMap<Vec<u8>, Vec<u8>>,
    observer: &mut impl SnapshotObserver,
) -> Result<String, WorkspaceSnapshotUnavailableReasonV1> {
    let mut digest = Context::new(&SHA256);
    digest.update(SNAPSHOT_DOMAIN);
    let mut content_bytes = 0_u64;
    for path in paths {
        hash_entry(
            &mut digest,
            root,
            path,
            tracked.contains_key(path),
            &mut content_bytes,
            observer,
        )?;
    }
    Ok(lowercase_hex(digest.finish().as_ref()))
}

fn run_git(
    runner: &impl CommandRunner,
    root: &Path,
    args: &[&str],
) -> Result<crate::process::CommandOutput, WorkspaceSnapshotUnavailableReasonV1> {
    let environment = sanitized_git_environment(std::env::vars_os());
    let environment = environment
        .iter()
        .map(|(name, value)| (name.as_os_str(), value.as_os_str()))
        .collect::<Vec<_>>();
    let arguments = EXECUTION_ROOT_GIT_ARGUMENTS
        .iter()
        .chain(args)
        .copied()
        .collect::<Vec<_>>();
    let output = runner
        .run(CommandRequest {
            program: Path::new("git"),
            args: &arguments,
            timeout: GIT_TIMEOUT,
            maximum_stdout_bytes: MAXIMUM_GIT_OUTPUT_BYTES,
            clear_environment: true,
            environment: &environment,
            current_directory: Some(root),
        })
        .map_err(|failure| match failure {
            CommandProbeError::CommandNotFound
            | CommandProbeError::Spawn
            | CommandProbeError::Timeout
            | CommandProbeError::Wait
            | CommandProbeError::PipeRead => WorkspaceSnapshotUnavailableReasonV1::GitUnavailable,
        })?;
    if output.truncated {
        Err(WorkspaceSnapshotUnavailableReasonV1::GitOutputLimitExceeded)
    } else {
        Ok(output)
    }
}

/// The engine variables a snapshot's Git inherits: the program search path, and the
/// user's home and configuration directories, through which
/// `git ls-files --exclude-standard` reads the user's own ignore file.
const SNAPSHOT_INHERITED_GIT_ENVIRONMENT: &[&str] = &["PATH", "HOME", "XDG_CONFIG_HOME"];

/// Refuses every fetch. Git 2.45 and later read `GIT_NO_LAZY_FETCH`; an empty
/// `GIT_ALLOW_PROTOCOL` is the complete list of allowed transports, overriding the
/// repository's `protocol.*.allow`, so every admitted Git refuses every transport.
const SNAPSHOT_FETCH_REFUSAL_GIT_ENVIRONMENT: &[(&str, &str)] =
    &[("GIT_NO_LAZY_FETCH", "1"), ("GIT_ALLOW_PROTOCOL", "")];

fn sanitized_git_environment(
    source: impl IntoIterator<Item = (OsString, OsString)>,
) -> Vec<(OsString, OsString)> {
    let mut environment = source
        .into_iter()
        .filter(|(name, _)| {
            SNAPSHOT_INHERITED_GIT_ENVIRONMENT
                .iter()
                .any(|inherited| name == inherited)
        })
        .collect::<Vec<_>>();
    environment.extend(
        EXECUTION_ROOT_GIT_ENVIRONMENT
            .iter()
            .chain(SNAPSHOT_FETCH_REFUSAL_GIT_ENVIRONMENT)
            .chain(&[("GIT_ATTR_NOSYSTEM", "1")])
            .map(|(name, value)| (OsString::from(name), OsString::from(value))),
    );
    environment
}

fn parse_staged_entries(
    bytes: &[u8],
) -> Result<BTreeMap<Vec<u8>, Vec<u8>>, WorkspaceSnapshotUnavailableReasonV1> {
    let mut entries = BTreeMap::new();
    for entry in nul_entries(bytes)? {
        let separator = entry
            .iter()
            .position(|byte| *byte == b'\t')
            .ok_or(WorkspaceSnapshotUnavailableReasonV1::GitUnavailable)?;
        let (facts, path_with_separator) = entry.split_at(separator);
        let path = path_with_separator
            .get(1..)
            .ok_or(WorkspaceSnapshotUnavailableReasonV1::GitUnavailable)?;
        let mut fields = facts.split(|byte| *byte == b' ');
        let mode = fields
            .next()
            .ok_or(WorkspaceSnapshotUnavailableReasonV1::GitUnavailable)?;
        let oid = fields
            .next()
            .ok_or(WorkspaceSnapshotUnavailableReasonV1::GitUnavailable)?;
        let stage = fields
            .next()
            .ok_or(WorkspaceSnapshotUnavailableReasonV1::GitUnavailable)?;
        if fields.next().is_some() || oid.is_empty() || stage != b"0" || mode == b"160000" {
            return Err(if mode == b"160000" {
                WorkspaceSnapshotUnavailableReasonV1::Gitlink
            } else {
                WorkspaceSnapshotUnavailableReasonV1::GitUnavailable
            });
        }
        validate_relative_path(path)?;
        if entries.insert(path.to_vec(), facts.to_vec()).is_some() {
            return Err(WorkspaceSnapshotUnavailableReasonV1::GitUnavailable);
        }
    }
    Ok(entries)
}

fn enumerate_paths(
    runner: &impl CommandRunner,
    root: &Path,
) -> Result<Vec<Vec<u8>>, WorkspaceSnapshotUnavailableReasonV1> {
    let output = run_git(
        runner,
        root,
        &[
            "ls-files",
            "--cached",
            "--others",
            "--exclude-standard",
            "-z",
        ],
    )?;
    if !output.success {
        return Err(WorkspaceSnapshotUnavailableReasonV1::GitUnavailable);
    }
    let mut paths = BTreeSet::new();
    for path in nul_entries(&output.stdout)? {
        validate_relative_path(path)?;
        if !paths.insert(path.to_vec()) {
            return Err(WorkspaceSnapshotUnavailableReasonV1::GitUnavailable);
        }
        if paths.len() > MAXIMUM_ENTRIES {
            return Err(WorkspaceSnapshotUnavailableReasonV1::EntryLimitExceeded);
        }
    }
    Ok(paths.into_iter().collect())
}

fn nul_entries(bytes: &[u8]) -> Result<Vec<&[u8]>, WorkspaceSnapshotUnavailableReasonV1> {
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    if !bytes.ends_with(&[0]) {
        return Err(WorkspaceSnapshotUnavailableReasonV1::GitUnavailable);
    }
    Ok(bytes[..bytes.len() - 1].split(|byte| *byte == 0).collect())
}

fn validate_relative_path(path: &[u8]) -> Result<(), WorkspaceSnapshotUnavailableReasonV1> {
    if path.is_empty()
        || path.starts_with(b"/")
        || path
            .split(|byte| *byte == b'/')
            .any(|component| component.is_empty() || component == b"." || component == b"..")
    {
        Err(WorkspaceSnapshotUnavailableReasonV1::GitUnavailable)
    } else {
        Ok(())
    }
}

fn hash_entry(
    digest: &mut Context,
    root: &OwnedFd,
    path: &[u8],
    tracked: bool,
    content_bytes: &mut u64,
    observer: &mut impl SnapshotObserver,
) -> Result<(), WorkspaceSnapshotUnavailableReasonV1> {
    let Some((parent, name)) = open_parent(root, path)? else {
        return hash_missing_entry(digest, path, tracked);
    };
    let before = match statat(&parent, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(metadata) => metadata,
        Err(rustix::io::Errno::NOENT) => return hash_missing_entry(digest, path, tracked),
        Err(_) => return Err(WorkspaceSnapshotUnavailableReasonV1::MutationAroundRead),
    };
    let kind = FileType::from_raw_mode(before.st_mode);
    let mode = if kind == FileType::RegularFile {
        if before.st_mode & 0o111 == 0 {
            b"100644".as_slice()
        } else {
            b"100755".as_slice()
        }
    } else if kind == FileType::Symlink {
        b"120000".as_slice()
    } else {
        return Err(WorkspaceSnapshotUnavailableReasonV1::UnsupportedEntry);
    };
    hash_field(digest, path)?;
    hash_field(digest, mode)?;

    if kind == FileType::RegularFile {
        let descriptor = openat(
            &parent,
            name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|_| WorkspaceSnapshotUnavailableReasonV1::MutationAroundRead)?;
        let opened =
            fstat(&descriptor).map_err(|_| WorkspaceSnapshotUnavailableReasonV1::IoUnavailable)?;
        if !same_identity(&before, &opened) || opened.st_size < 0 {
            return Err(WorkspaceSnapshotUnavailableReasonV1::MutationAroundRead);
        }
        let size = u64::try_from(opened.st_size)
            .map_err(|_| WorkspaceSnapshotUnavailableReasonV1::ContentLimitExceeded)?;
        *content_bytes = content_bytes
            .checked_add(size)
            .filter(|total| *total <= MAXIMUM_CONTENT_BYTES)
            .ok_or(WorkspaceSnapshotUnavailableReasonV1::ContentLimitExceeded)?;
        let mut file = File::from(descriptor);
        hash_file_contents(&mut file, size, digest)?;
        observer.content_read(path);
        let after =
            fstat(&file).map_err(|_| WorkspaceSnapshotUnavailableReasonV1::IoUnavailable)?;
        let named = statat(&parent, name, AtFlags::SYMLINK_NOFOLLOW)
            .map_err(|_| WorkspaceSnapshotUnavailableReasonV1::MutationAroundRead)?;
        if !stable_metadata(&before, &after) || !same_identity(&before, &named) {
            return Err(WorkspaceSnapshotUnavailableReasonV1::MutationAroundRead);
        }
    } else {
        let target = readlinkat(&parent, name, Vec::new())
            .map_err(|_| WorkspaceSnapshotUnavailableReasonV1::MutationAroundRead)?;
        let target = target.as_bytes();
        let size = u64::try_from(target.len())
            .map_err(|_| WorkspaceSnapshotUnavailableReasonV1::ContentLimitExceeded)?;
        *content_bytes = content_bytes
            .checked_add(size)
            .filter(|total| *total <= MAXIMUM_CONTENT_BYTES)
            .ok_or(WorkspaceSnapshotUnavailableReasonV1::ContentLimitExceeded)?;
        hash_field(digest, target)?;
        observer.content_read(path);
        let after = statat(&parent, name, AtFlags::SYMLINK_NOFOLLOW)
            .map_err(|_| WorkspaceSnapshotUnavailableReasonV1::MutationAroundRead)?;
        if !stable_metadata(&before, &after) {
            return Err(WorkspaceSnapshotUnavailableReasonV1::MutationAroundRead);
        }
    }
    Ok(())
}

fn hash_file_contents(
    file: &mut File,
    size: u64,
    digest: &mut Context,
) -> Result<(), WorkspaceSnapshotUnavailableReasonV1> {
    digest.update(&size.to_be_bytes());
    stream_file_contents(file, size, digest).map_err(|error| match error.kind() {
        io::ErrorKind::InvalidData => WorkspaceSnapshotUnavailableReasonV1::MutationAroundRead,
        _ => WorkspaceSnapshotUnavailableReasonV1::IoUnavailable,
    })
}

fn stream_file_contents(file: &mut File, size: u64, digest: &mut Context) -> io::Result<()> {
    let mut remaining = size;
    let mut buffer = vec![0; FILE_BUFFER_BYTES];
    while remaining != 0 {
        let maximum = usize::try_from(remaining.min(FILE_BUFFER_BYTES as u64))
            .map_err(|_| workspace_limit())?;
        let read = file.read(&mut buffer[..maximum])?;
        if read == 0 {
            return Err(workspace_changed());
        }
        digest.update(&buffer[..read]);
        remaining -= u64::try_from(read).map_err(|_| workspace_limit())?;
    }
    if file.read(&mut buffer[..1])? != 0 {
        return Err(workspace_changed());
    }
    Ok(())
}

fn hash_missing_entry(
    digest: &mut Context,
    path: &[u8],
    tracked: bool,
) -> Result<(), WorkspaceSnapshotUnavailableReasonV1> {
    if !tracked {
        return Err(WorkspaceSnapshotUnavailableReasonV1::MutationAroundRead);
    }
    hash_field(digest, path)?;
    hash_field(digest, b"000000")?;
    hash_field(digest, b"")
}

fn open_parent<'a>(
    root: &OwnedFd,
    path: &'a [u8],
) -> Result<Option<(OwnedFd, &'a OsStr)>, WorkspaceSnapshotUnavailableReasonV1> {
    let path = Path::new(OsStr::from_bytes(path));
    let mut components = path.components().peekable();
    let mut parent = dup(root).map_err(|_| WorkspaceSnapshotUnavailableReasonV1::IoUnavailable)?;
    while let Some(component) = components.next() {
        let Component::Normal(name) = component else {
            return Err(WorkspaceSnapshotUnavailableReasonV1::GitUnavailable);
        };
        if components.peek().is_none() {
            return Ok(Some((parent, name)));
        }
        parent = match openat(
            &parent,
            name,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(parent) => parent,
            Err(rustix::io::Errno::NOENT) => return Ok(None),
            Err(_) => return Err(WorkspaceSnapshotUnavailableReasonV1::MutationAroundRead),
        };
    }
    Err(WorkspaceSnapshotUnavailableReasonV1::GitUnavailable)
}

fn hash_field(
    digest: &mut Context,
    bytes: &[u8],
) -> Result<(), WorkspaceSnapshotUnavailableReasonV1> {
    let length = u64::try_from(bytes.len())
        .map_err(|_| WorkspaceSnapshotUnavailableReasonV1::ContentLimitExceeded)?;
    digest.update(&length.to_be_bytes());
    digest.update(bytes);
    Ok(())
}

fn same_identity(left: &rustix::fs::Stat, right: &rustix::fs::Stat) -> bool {
    left.st_dev == right.st_dev
        && left.st_ino == right.st_ino
        && left.st_mode == right.st_mode
        && left.st_size == right.st_size
        && left.st_nlink == right.st_nlink
}

fn stable_metadata(left: &rustix::fs::Stat, right: &rustix::fs::Stat) -> bool {
    same_identity(left, right)
        && left.st_mtime == right.st_mtime
        && left.st_mtime_nsec == right.st_mtime_nsec
        && left.st_ctime == right.st_ctime
        && left.st_ctime_nsec == right.st_ctime_nsec
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::ffi::OsStringExt as _;
    use std::os::unix::fs::{PermissionsExt as _, symlink};
    use std::path::PathBuf;
    use std::process::Command;

    use super::*;

    fn git(root: &Path, args: &[&str]) {
        let status = Command::new("git")
            .args(args)
            .current_dir(root)
            .status()
            .unwrap();
        assert!(status.success());
    }

    fn repository() -> tempfile::TempDir {
        let temporary = tempfile::tempdir().unwrap();
        git(temporary.path(), &["init", "--quiet"]);
        git(
            temporary.path(),
            &["config", "user.name", "Snapshot Fixture"],
        );
        git(
            temporary.path(),
            &["config", "user.email", "snapshot@example.invalid"],
        );
        git(temporary.path(), &["config", "commit.gpgsign", "false"]);
        fs::write(temporary.path().join("tracked"), b"initial\n").unwrap();
        fs::write(temporary.path().join(".gitignore"), b"*.ignored\n").unwrap();
        git(temporary.path(), &["add", "tracked", ".gitignore"]);
        git(temporary.path(), &["commit", "--quiet", "-m", "initial"]);
        temporary
    }

    #[test]
    fn workspace_snapshot_replay_requires_tracked_unchanged_files() {
        let repository = repository();
        let root = repository.path();
        let admitted = AdmittedExecutionRoot::admit(root).unwrap();
        assert!(WorkspaceReplaySource::capture(&admitted).is_some());

        for entry in ["untracked", "untracked.ignored"] {
            fs::write(root.join(entry), b"extra").unwrap();
            assert!(
                WorkspaceReplaySource::capture(&admitted).is_none(),
                "{entry}"
            );
            fs::remove_file(root.join(entry)).unwrap();
        }

        let file = root.join("tracked");
        let alias = root.with_extension("linked");
        fs::hard_link(&file, &alias).unwrap();
        assert!(WorkspaceReplaySource::capture(&admitted).is_none());
        fs::remove_file(alias).unwrap();

        fs::write(&file, b"initial\r\n").unwrap();
        git(root, &["config", "core.autocrlf", "true"]);
        assert!(WorkspaceReplaySource::capture(&admitted).is_none());
        fs::write(&file, b"initial\n").unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o755)).unwrap();
        git(root, &["config", "core.filemode", "false"]);
        assert!(WorkspaceReplaySource::capture(&admitted).is_none());
        fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();

        fs::write(&file, b"staged\n").unwrap();
        git(root, &["add", "tracked"]);
        fs::write(file, b"initial\n").unwrap();
        assert!(WorkspaceReplaySource::capture(&admitted).is_none());
    }

    #[test]
    fn workspace_snapshot_replay_checkout_ignores_source_hooks_and_filters() {
        let repository = repository();
        let source_root = &repository.path().canonicalize().unwrap();
        let checkout = tempfile::tempdir().unwrap();
        let (_outside, hook, marker) = marking_program("post-checkout");
        let hooks = hook.parent().unwrap().to_str().unwrap();
        git(source_root, &["config", "core.hooksPath", hooks]);
        git(
            source_root,
            &["config", "core.fsmonitor", hook.to_str().unwrap()],
        );
        git(
            source_root,
            &["config", "filter.fixture.smudge", hook.to_str().unwrap()],
        );
        fs::write(
            source_root.join(".gitattributes"),
            b"tracked filter=fixture\n",
        )
        .unwrap();
        git(
            source_root,
            &["-c", "core.fsmonitor=false", "add", ".gitattributes"],
        );
        git(
            source_root,
            &[
                "-c",
                "core.fsmonitor=false",
                "commit",
                "--quiet",
                "-m",
                "attribute",
            ],
        );

        let source =
            WorkspaceReplaySource::capture(&AdmittedExecutionRoot::admit(source_root).unwrap())
                .expect("the starting bytes equal the pinned blobs");
        let directory = open_directory_path(checkout.path()).unwrap();
        assert_eq!(
            source.materialize([source_root.as_path()], checkout.path(), &directory),
            Some(())
        );
        assert_eq!(
            fs::read(checkout.path().join("tracked")).unwrap(),
            b"initial\n"
        );
        assert!(!marker.exists());
    }

    #[test]
    fn workspace_snapshot_replay_rejects_transformed_checkout_bytes() {
        let repository = repository();
        let source_root = &repository.path().canonicalize().unwrap();
        fs::write(
            source_root.join(".gitattributes"),
            b"tracked text eol=crlf\n",
        )
        .unwrap();
        git(source_root, &["add", ".gitattributes"]);
        git(source_root, &["commit", "--quiet", "-m", "convert endings"]);
        let source =
            WorkspaceReplaySource::capture(&AdmittedExecutionRoot::admit(source_root).unwrap())
                .expect("the working file still matches the pinned blob");
        let checkout = tempfile::tempdir().unwrap();
        let directory = open_directory_path(checkout.path()).unwrap();
        assert_eq!(
            source.materialize([source_root.as_path()], checkout.path(), &directory),
            None
        );
        assert_eq!(
            fs::read(checkout.path().join("tracked")).unwrap(),
            b"initial\r\n"
        );
    }

    #[test]
    fn workspace_snapshot_replay_refuses_external_git_metadata() {
        let repository = repository();
        let root = repository.path();
        let admitted = AdmittedExecutionRoot::admit(root).unwrap();
        fs::write(root.join(".git/objects/info/alternates"), b"/missing\n").unwrap();
        assert!(WorkspaceReplaySource::capture(&admitted).is_none());

        fs::rename(root.join(".git"), root.join("gitdir")).unwrap();
        fs::write(root.join(".git"), b"gitdir: gitdir\n").unwrap();
        assert!(WorkspaceReplaySource::capture(&admitted).is_none());
    }

    fn rev_parse(root: &Path, revision: &str) -> String {
        let oid = Command::new("git")
            .args(["rev-parse", revision])
            .current_dir(root)
            .output()
            .unwrap()
            .stdout;
        std::str::from_utf8(&oid).unwrap().trim().to_owned()
    }

    fn available(snapshot: &WorkspaceSnapshotV1) -> &str {
        snapshot.value.as_deref().unwrap()
    }

    /// An executable outside the work tree that appends a line to the returned marker
    /// each time it runs and exits 1.
    fn marking_program(name: &str) -> (tempfile::TempDir, PathBuf, PathBuf) {
        let outside = tempfile::tempdir().unwrap();
        let marker = outside.path().join("marker");
        let program = outside.path().join(name);
        fs::write(
            &program,
            format!("#!/bin/sh\necho ran >> '{}'\nexit 1\n", marker.display()),
        )
        .unwrap();
        fs::set_permissions(&program, fs::Permissions::from_mode(0o755)).unwrap();
        (outside, program, marker)
    }

    #[test]
    fn snapshot_digest_keeps_the_retained_domain_framing() {
        let temporary = tempfile::tempdir().unwrap();
        let root = open_directory_path(temporary.path()).unwrap();
        let empty = hash_entries(&root, &[], &BTreeMap::new(), &mut NoopSnapshotObserver).unwrap();
        let mut framing = Context::new(&SHA256);
        framing.update(b"scherzo-workspace-snapshot\0git_worktree_sha256_v1\0");
        assert_eq!(empty, lowercase_hex(framing.finish().as_ref()));
    }

    #[test]
    fn snapshot_git_environment_removes_repository_routing_and_configuration() {
        let inherited = [
            ("PATH", "/fixture/bin"),
            ("HOME", "/fixture/home"),
            ("XDG_CONFIG_HOME", "/fixture/config"),
        ];
        let withheld = [
            ("LC_ALL", "hostile"),
            ("GIT_DIR", "/hostile/git"),
            ("GIT_WORK_TREE", "/hostile/tree"),
            ("GIT_INDEX_FILE", "/hostile/index"),
            ("GIT_CONFIG_COUNT", "1"),
            ("GIT_CONFIG_KEY_0", "core.hooksPath"),
            ("GIT_CONFIG_VALUE_0", "/hostile/hooks"),
            ("USEFUL_FIXTURE_CREDENTIAL", "secret"),
            ("GIT_EXEC_PATH", "/hostile/libexec"),
            ("GIT_ALLOW_PROTOCOL", "ext"),
        ];
        let environment = sanitized_git_environment(
            inherited
                .iter()
                .chain(&withheld)
                .map(|(name, value)| (OsString::from(name), OsString::from(value))),
        );
        let names = environment.len();
        let environment = environment.into_iter().collect::<BTreeMap<_, _>>();
        assert_eq!(names, environment.len());

        // Written out, not read from the shared definition: this is the pin of what the
        // snapshot's Git receives.
        let expected = inherited
            .iter()
            .chain(&[
                ("LC_ALL", "C"),
                ("GIT_CONFIG_GLOBAL", "/dev/null"),
                ("GIT_CONFIG_NOSYSTEM", "1"),
                ("GIT_OPTIONAL_LOCKS", "0"),
                ("GIT_NO_REPLACE_OBJECTS", "1"),
                ("GIT_TERMINAL_PROMPT", "0"),
                ("GIT_NO_LAZY_FETCH", "1"),
                ("GIT_ALLOW_PROTOCOL", ""),
                ("GIT_ATTR_NOSYSTEM", "1"),
            ])
            .map(|(name, value)| (OsString::from(name), OsString::from(value)))
            .collect::<BTreeMap<_, _>>();
        assert_eq!(environment, expected);
    }

    #[test]
    fn continuation_comparison_requires_same_root_and_engine_settlement() {
        use super::super::publication::{WorkspaceModifiedUnknownV1, WorkspaceModifiedV1};
        let repo = repository();
        let start = capture_start_snapshot(repo.path());
        let previous =
            capture_settlement_snapshot(repo.path(), WorkspaceSnapshotSettlementV1::Engine);
        assert_eq!(
            compare_continuation_snapshots(repo.path(), repo.path(), &start, Some(&previous)),
            WorkspaceModifiedV1::Known(false)
        );
        std::fs::write(repo.path().join("modified.txt"), "changed").unwrap();
        let changed = capture_start_snapshot(repo.path());
        assert_eq!(
            compare_continuation_snapshots(repo.path(), repo.path(), &changed, Some(&previous)),
            WorkspaceModifiedV1::Known(true)
        );
        let unknown = WorkspaceModifiedV1::Unknown(WorkspaceModifiedUnknownV1::Unknown);
        assert_eq!(
            compare_continuation_snapshots(
                repo.path(),
                Path::new("/other-root"),
                &start,
                Some(&previous)
            ),
            unknown
        );
        let abandoned = capture_settlement_snapshot(
            repo.path(),
            WorkspaceSnapshotSettlementV1::AbandonmentRecovery,
        );
        assert_eq!(
            compare_continuation_snapshots(repo.path(), repo.path(), &start, Some(&abandoned)),
            unknown
        );
        assert_eq!(
            compare_continuation_snapshots(repo.path(), repo.path(), &start, None),
            unknown
        );
    }

    #[test]
    fn cloud_preparation_records_unavailable_snapshot_instead_of_missing_evidence() {
        let prior = serde_json::to_value(capture_settlement_snapshot(
            Path::new("/cloud-snapshot-fixture-missing"),
            WorkspaceSnapshotSettlementV1::Engine,
        ))
        .unwrap();
        let observed = capture_cloud_continuation_snapshot(
            Path::new("/cloud-snapshot-fixture-missing"),
            Some(&prior),
        )
        .unwrap();
        assert!(observed.start_snapshot["unavailable"].is_string());
        assert_eq!(observed.modified, serde_json::json!("unknown"));
    }

    #[test]
    fn snapshot_distinguishes_content_modes_untracked_and_symlinks() {
        let repository = repository();
        let root = repository.path();
        let initial = capture_with(root, None, &SystemCommandRunner, &mut NoopSnapshotObserver);
        assert!(initial.validate(false));

        fs::write(root.join("transient.ignored"), b"excluded\n").unwrap();
        let ignored = capture_with(root, None, &SystemCommandRunner, &mut NoopSnapshotObserver);
        assert_eq!(available(&initial), available(&ignored));

        fs::create_dir(root.join("nested")).unwrap();
        fs::write(root.join("nested/untracked"), b"nested\n").unwrap();
        let nested = capture_with(root, None, &SystemCommandRunner, &mut NoopSnapshotObserver);
        assert_ne!(available(&ignored), available(&nested));
        fs::remove_dir_all(root.join("nested")).unwrap();

        fs::write(root.join("tracked"), b"changed\n").unwrap();
        let changed = capture_with(root, None, &SystemCommandRunner, &mut NoopSnapshotObserver);
        assert_ne!(available(&initial), available(&changed));

        fs::write(root.join("tracked"), b"initial\n").unwrap();
        let mut permissions = fs::metadata(root.join("tracked")).unwrap().permissions();
        permissions.set_mode(0o755);
        fs::set_permissions(root.join("tracked"), permissions).unwrap();
        let executable = capture_with(root, None, &SystemCommandRunner, &mut NoopSnapshotObserver);
        assert_ne!(available(&initial), available(&executable));

        fs::remove_file(root.join("tracked")).unwrap();
        symlink("target-a", root.join("tracked")).unwrap();
        let symlink_a = capture_with(root, None, &SystemCommandRunner, &mut NoopSnapshotObserver);
        fs::remove_file(root.join("tracked")).unwrap();
        symlink("target-b", root.join("tracked")).unwrap();
        let symlink_b = capture_with(root, None, &SystemCommandRunner, &mut NoopSnapshotObserver);
        assert_ne!(available(&symlink_a), available(&symlink_b));
        fs::remove_file(root.join("tracked")).unwrap();
        symlink(
            std::ffi::OsString::from_vec(vec![b't', 0xff]),
            root.join("tracked"),
        )
        .unwrap();
        let raw_symlink = capture_with(root, None, &SystemCommandRunner, &mut NoopSnapshotObserver);
        assert_ne!(available(&symlink_b), available(&raw_symlink));

        fs::write(root.join("untracked"), b"extra\n").unwrap();
        let untracked = capture_with(root, None, &SystemCommandRunner, &mut NoopSnapshotObserver);
        assert_ne!(available(&raw_symlink), available(&untracked));
    }

    struct MutateAfterRead {
        root: std::path::PathBuf,
        mutated: bool,
    }

    impl SnapshotObserver for MutateAfterRead {
        fn content_read(&mut self, path: &[u8]) {
            if !self.mutated && path == b"tracked" {
                fs::write(self.root.join("tracked"), b"mutated\n").unwrap();
                self.mutated = true;
            }
        }
    }

    #[test]
    fn snapshot_reports_mutation_around_read_without_using_time_for_synchronization() {
        let repository = repository();
        let mut observer = MutateAfterRead {
            root: repository.path().to_owned(),
            mutated: false,
        };
        let snapshot = capture_with(repository.path(), None, &SystemCommandRunner, &mut observer);
        assert_eq!(
            snapshot.unavailable,
            Some(WorkspaceSnapshotUnavailableReasonV1::MutationAroundRead)
        );
    }

    #[test]
    fn snapshot_records_stable_deletion_when_a_tracked_parent_is_absent() {
        let repository = repository();
        let root = repository.path();
        fs::create_dir(root.join("nested")).unwrap();
        fs::write(root.join("nested/tracked"), b"nested\n").unwrap();
        git(root, &["add", "nested/tracked"]);
        let present = capture_with(root, None, &SystemCommandRunner, &mut NoopSnapshotObserver);

        fs::remove_dir_all(root.join("nested")).unwrap();
        let deleted = capture_with(root, None, &SystemCommandRunner, &mut NoopSnapshotObserver);

        assert!(deleted.validate(false));
        assert_ne!(available(&present), available(&deleted));
    }

    struct ReplaceIndexEntryWithGitlink {
        root: std::path::PathBuf,
        oid: String,
        mutated: bool,
    }

    impl SnapshotObserver for ReplaceIndexEntryWithGitlink {
        fn enumerated(&mut self, _paths: &[Vec<u8>]) {
            if !self.mutated {
                git(
                    &self.root,
                    &[
                        "update-index",
                        "--add",
                        "--cacheinfo",
                        "160000",
                        &self.oid,
                        "tracked",
                    ],
                );
                self.mutated = true;
            }
        }
    }

    #[test]
    fn snapshot_rechecks_staged_facts_after_enumeration() {
        let repository = repository();
        let mut observer = ReplaceIndexEntryWithGitlink {
            root: repository.path().to_owned(),
            oid: rev_parse(repository.path(), "HEAD"),
            mutated: false,
        };

        let snapshot = capture_with(repository.path(), None, &SystemCommandRunner, &mut observer);

        assert_eq!(
            snapshot.unavailable,
            Some(WorkspaceSnapshotUnavailableReasonV1::Gitlink)
        );
    }

    #[test]
    fn unavailable_snapshot_retains_typed_reason_and_settlement_provenance() {
        let snapshot = capture_settlement_snapshot(
            Path::new("/snapshot-fixture-does-not-exist"),
            WorkspaceSnapshotSettlementV1::AbandonmentRecovery,
        );
        assert_eq!(
            snapshot.unavailable,
            Some(WorkspaceSnapshotUnavailableReasonV1::IoUnavailable)
        );
        assert_eq!(
            snapshot.settled_by,
            Some(WorkspaceSnapshotSettlementV1::AbandonmentRecovery)
        );
        assert!(snapshot.validate(true));
    }

    #[test]
    fn snapshot_rejects_gitlinks() {
        let repository = repository();
        let oid = rev_parse(repository.path(), "HEAD");
        git(
            repository.path(),
            &[
                "update-index",
                "--add",
                "--cacheinfo",
                "160000",
                &oid,
                "vendor",
            ],
        );
        let snapshot = capture_with(
            repository.path(),
            Some(WorkspaceSnapshotSettlementV1::Engine),
            &SystemCommandRunner,
            &mut NoopSnapshotObserver,
        );
        assert_eq!(
            snapshot.unavailable,
            Some(WorkspaceSnapshotUnavailableReasonV1::Gitlink)
        );
        assert!(snapshot.validate(true));
    }

    #[test]
    fn snapshot_runs_no_repository_configured_fsmonitor() {
        let repository = repository();
        let root = repository.path();
        let (_outside, script, marker) = marking_program("fsmonitor");
        git(
            root,
            &["config", "core.fsmonitor", script.to_str().unwrap()],
        );

        let start = capture_start_snapshot(root);
        let settlement = capture_settlement_snapshot(root, WorkspaceSnapshotSettlementV1::Engine);

        assert_eq!(available(&start), available(&settlement));
        assert!(!marker.exists());
    }

    struct ReadOnlySnapshotGit;

    impl CommandRunner for ReadOnlySnapshotGit {
        fn run(
            &self,
            command: CommandRequest<'_>,
        ) -> Result<crate::process::CommandOutput, CommandProbeError> {
            assert_eq!(command.program, Path::new("git"));
            let mut arguments = command.args;
            while let [
                "--no-pager" | "--no-optional-locks" | "--no-replace-objects",
                rest @ ..,
            ]
            | ["-c", _, rest @ ..] = arguments
            {
                arguments = rest;
            }
            assert!(
                matches!(
                    arguments,
                    ["rev-parse", "--show-toplevel"]
                        | [
                            "ls-files",
                            "--cached",
                            "--others",
                            "--exclude-standard",
                            "-z"
                        ]
                        | ["ls-files", "--cached", "--stage", "-z"]
                ),
                "unexpected snapshot Git invocation: {:?}",
                command.args
            );
            SystemCommandRunner.run(command)
        }
    }

    #[test]
    fn snapshot_with_inert_filter_configuration_uses_read_only_git_commands() {
        let repository = repository();
        let root = repository.path();
        git(
            root,
            &["config", "filter.snapshot-fixture.required", "true"],
        );
        fs::write(
            root.join(".gitattributes"),
            b"tracked filter=snapshot-fixture\n",
        )
        .unwrap();
        fs::write(root.join("tracked"), b"changed\n").unwrap();

        let start = capture_with(root, None, &ReadOnlySnapshotGit, &mut NoopSnapshotObserver);
        let settlement = capture_with(
            root,
            Some(WorkspaceSnapshotSettlementV1::Engine),
            &ReadOnlySnapshotGit,
            &mut NoopSnapshotObserver,
        );

        assert!(start.validate(false));
        assert!(settlement.validate(true));
        assert_eq!(available(&start), available(&settlement));
    }

    #[test]
    fn snapshot_starts_no_lazy_fetch_for_a_sparse_index_missing_a_tree() {
        let repository = repository();
        let root = repository.path();
        fs::create_dir(root.join("dir")).unwrap();
        fs::write(root.join("dir/f"), b"sparse\n").unwrap();
        fs::create_dir(root.join("keep")).unwrap();
        fs::write(root.join("keep/g"), b"kept\n").unwrap();
        git(root, &["add", "dir/f", "keep/g"]);
        git(root, &["commit", "--quiet", "-m", "sparse"]);
        git(
            root,
            &["sparse-checkout", "init", "--cone", "--sparse-index"],
        );
        git(root, &["sparse-checkout", "set", "keep"]);
        let tree = rev_parse(root, "HEAD:dir");
        let (directory, file) = tree.split_at(2);
        fs::remove_file(root.join(".git/objects").join(directory).join(file)).unwrap();

        let (_outside, script, marker) = marking_program("remote");
        let url = format!("ext::{}", script.to_str().unwrap());
        git(root, &["config", "extensions.partialClone", "origin"]);
        git(root, &["config", "remote.origin.promisor", "true"]);
        git(root, &["config", "remote.origin.url", &url]);
        git(root, &["config", "protocol.ext.allow", "always"]);

        capture_settlement_snapshot(root, WorkspaceSnapshotSettlementV1::Engine);

        assert!(!marker.exists());
    }
}
