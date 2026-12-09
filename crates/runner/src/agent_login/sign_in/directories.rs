//! Private agent sign-in directories and the runner's separate generation records.

use std::collections::BTreeSet;
use std::fs::File;
use std::io::{self, Read as _, Write as _};
use std::os::fd::OwnedFd;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use rustix::fs::{
    AtFlags, Dir, FileType, Mode, OFlags, Stat, fchmod, fstat, fsync, mkdirat, open, openat,
    renameat, statat, unlinkat,
};
use rustix::io::Errno;
use useful_execution::{RemovalError, StepViewRoot, open_directory_at, remove_open_tree_at};
use useful_support::valid_typed_id;

use super::wire::{Provider, valid_generation};
use crate::agent_login::directory::{DIRECTORY, LoginDirectory, ensure_private_directory_at};

const SIGN_INS: &str = "sign-ins";
const GENERATION_PREFIX: &str = ".generation-";
const LEGACY_STAGING_PREFIX: &str = ".staging-";
const PREVIOUS_PREFIX: &str = ".previous-";
const RECORD_LIMIT: u64 = 128;
const PRIVATE_FILE_MODE: u32 = 0o600;
static TEMPORARY_SEQUENCE: AtomicU64 = AtomicU64::new(0);

pub(super) struct SignInDirectories {
    root: PathBuf,
    directory: Arc<OwnedFd>,
    view_root: StepViewRoot,
}

pub(super) struct StoredSignIn {
    pub(super) id: String,
    pub(super) generation: u64,
    pub(super) provider: Provider,
    directory_name: String,
    identity: Stat,
}

impl SignInDirectories {
    pub(super) fn open(directory: &LoginDirectory) -> io::Result<Self> {
        let path = std::path::absolute(directory.path())?;
        let parent = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
        let parent = open(
            parent,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        let login = ensure_private_directory_at(&parent, DIRECTORY)?;
        let opened = File::from(ensure_private_directory_at(&login, SIGN_INS)?);
        let root = path.join(SIGN_INS);
        let view_root = StepViewRoot::from_directory(root.clone(), &opened)?;
        let directories = Self {
            root,
            directory: Arc::new(opened.into()),
            view_root,
        };
        directories.upgrade_legacy_generations()?;
        Ok(directories)
    }

    pub(super) fn step_view_root(&self) -> StepViewRoot {
        self.view_root.clone()
    }

    pub(super) fn stage(&self, session_id: &str) -> io::Result<StagingDirectory> {
        if !valid_typed_id(session_id, "rss_") {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        mkdirat(&*self.directory, session_id, Mode::RWXU)?;
        let opened = open_directory_at(&self.directory, session_id)?;
        let stage = StagingDirectory {
            root: Arc::clone(&self.directory),
            name: session_id.to_owned(),
            directory: Arc::new(opened),
            pending: true,
        };
        fchmod(&*stage.directory, Mode::RWXU)?;
        fsync(&*self.directory)?;
        Ok(stage)
    }

    pub(super) fn open_staging(&self, stage: &StagingDirectory) -> io::Result<ProgramDirectory> {
        ProgramDirectory::new(self.root.join(&stage.name), Arc::clone(&stage.directory))
    }

    #[cfg(test)]
    pub(super) fn staging_path(&self, session_id: &str) -> PathBuf {
        self.root.join(session_id)
    }

    pub(super) fn stored(&self) -> io::Result<Vec<StoredSignIn>> {
        let mut stored = Vec::new();
        self.for_each_sign_in(|id| {
            stored.extend(self.installed(id)?);
            Ok(())
        })?;
        stored.sort_by(|first, second| first.id.cmp(&second.id));
        Ok(stored)
    }

    fn upgrade_legacy_generations(&self) -> io::Result<()> {
        let mut legacy = Vec::new();
        self.for_each_sign_in(|id| {
            if let Ok(Some(directory)) = self.open_named_directory(id)
                && let Ok(metadata) = fstat(&*directory)
                && let Ok(Some(bytes)) = self.read_generation(id)
                && let Some((identity, mut fields)) = generation_fields(&bytes)
                && identity.matches(&metadata)
                && let Some(provider) = fields
                    .next()
                    .map_or(Some(Provider::ClaudeCode), Provider::named)
                && fields.next().is_none()
            {
                legacy.push((id.to_owned(), identity.generation, metadata, provider));
            }
            Ok(())
        })?;
        for (id, generation, metadata, provider) in legacy {
            self.write_generation(&id, generation, &metadata, provider, &id)?;
            fsync(&*self.directory)?;
        }
        Ok(())
    }

    fn for_each_sign_in(&self, mut visit: impl FnMut(&str) -> io::Result<()>) -> io::Result<()> {
        for entry in Dir::read_from(&*self.directory)? {
            let entry = entry?;
            if let Ok(name) = entry.file_name().to_str()
                && let Some(id) = name.strip_prefix(GENERATION_PREFIX)
                && valid_typed_id(id, "rsi_")
            {
                visit(id)?;
            }
        }
        Ok(())
    }

    pub(super) fn clear_unrecorded_directories(&self) -> io::Result<()> {
        let mut recorded = BTreeSet::new();
        self.for_each_sign_in(|id| {
            if let Some(bytes) = self.read_generation(id)?
                && let Some(record) = recorded_generation(&bytes, id)
            {
                recorded.insert(record.directory_name.to_owned());
            }
            Ok(())
        })?;
        self.clear_directories(|name| {
            (valid_typed_id(name, "rss_")
                || valid_typed_id(name, "rsi_")
                || session_directory_with_prefix(name, LEGACY_STAGING_PREFIX)
                || session_directory_with_prefix(name, PREVIOUS_PREFIX))
                && !recorded.contains(name)
        })
    }

    pub(super) fn clear_previous(&self) -> io::Result<()> {
        self.clear_directories(|name| session_directory_with_prefix(name, PREVIOUS_PREFIX))
    }

    fn clear_directories(&self, should_remove: impl Fn(&str) -> bool) -> io::Result<()> {
        for entry in Dir::read_from(&*self.directory)? {
            let entry = entry?;
            if let Ok(name) = entry.file_name().to_str()
                && should_remove(name)
            {
                remove_entry(&self.directory, name)?;
            }
        }
        Ok(())
    }

    /// Installs a directory only after Cloud has acknowledged the session and
    /// said which generation the installed directory will represent.
    pub(super) fn install(
        &self,
        stage: &mut StagingDirectory,
        id: &str,
        generation: u64,
        provider: Provider,
    ) -> io::Result<()> {
        let root = &*self.directory;
        let metadata = fstat(&*stage.directory)?;
        let named = statat(root, stage.name.as_str(), AtFlags::SYMLINK_NOFOLLOW)?;
        if !stage.pending
            || !Arc::ptr_eq(&self.directory, &stage.root)
            || FileType::from_raw_mode(named.st_mode) != FileType::Directory
            || !same_directory(&metadata, &named)
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let previous = self.installed(id)?;
        self.write_generation(id, generation, &metadata, provider, &stage.name)?;
        stage.pending = false;
        // The record already names the new directory. Keep the old directory
        // for the startup sweep if the record could not be synced or the rename fails.
        if fsync(root).is_ok()
            && let Some(previous) = previous
        {
            let backup = format!("{PREVIOUS_PREFIX}{}", stage.name);
            let _ = renameat(
                root,
                previous.directory_name.as_str(),
                root,
                backup.as_str(),
            );
        }
        Ok(())
    }

    /// The step receives a pathname rather than the store's descriptor. A
    /// relocated store can still be maintained, but its old path cannot be leased.
    pub(super) fn visible_path(&self, stored: &StoredSignIn) -> io::Result<PathBuf> {
        let path = self.root.join(&stored.directory_name);
        verify_path(&path, &stored.identity)?;
        Ok(path)
    }

    pub(super) fn open_installed(&self, id: &str) -> io::Result<Option<ProgramDirectory>> {
        match self.installed(id)? {
            Some(stored) => self.open_stored(&stored),
            None => Ok(None),
        }
    }

    fn open_named_directory(&self, name: &str) -> io::Result<Option<Arc<OwnedFd>>> {
        match open_directory_at(&self.directory, name) {
            Ok(directory) => Ok(Some(Arc::new(directory))),
            Err(Errno::NOENT | Errno::NOTDIR | Errno::LOOP) => Ok(None),
            Err(error) => Err(error.into()),
        }
    }

    pub(super) fn installed(&self, id: &str) -> io::Result<Option<StoredSignIn>> {
        let Some(bytes) = self.read_generation(id)? else {
            return Ok(None);
        };
        let Some(record) = recorded_generation(&bytes, id) else {
            return Ok(None);
        };
        let Some(directory) = self.open_named_directory(record.directory_name)? else {
            return Ok(None);
        };
        let metadata = fstat(&*directory)?;
        Ok(record.identity.matches(&metadata).then(|| StoredSignIn {
            id: id.to_owned(),
            generation: record.identity.generation,
            provider: record.provider,
            directory_name: record.directory_name.to_owned(),
            identity: metadata,
        }))
    }

    /// Status opens only the directories of programs about to run. The
    /// inventory need not hold a descriptor for every sign-in at once.
    pub(super) fn open_stored(
        &self,
        stored: &StoredSignIn,
    ) -> io::Result<Option<ProgramDirectory>> {
        let Some(directory) = self.open_recorded_directory(stored)? else {
            return Ok(None);
        };
        // A program cannot use a directory whose path no longer reaches it.
        Ok(ProgramDirectory::new(self.root.join(&stored.directory_name), directory).ok())
    }

    fn open_recorded_directory(&self, stored: &StoredSignIn) -> io::Result<Option<Arc<OwnedFd>>> {
        let Some(directory) = self.open_named_directory(&stored.directory_name)? else {
            return Ok(None);
        };
        let opened = fstat(&*directory)?;
        Ok(same_directory(&stored.identity, &opened).then_some(directory))
    }

    pub(super) fn remove(&self, id: &str) -> io::Result<()> {
        if let Some(stored) = self.installed(id)?
            && let Some(directory) = self.open_recorded_directory(&stored)?
        {
            remove_open_directory(&self.directory, &stored.directory_name, &directory)?;
        }
        unlink_file(&self.directory, &generation_name(id))
    }

    fn read_generation(&self, id: &str) -> io::Result<Option<Vec<u8>>> {
        let file = match openat(
            &*self.directory,
            generation_name(id).as_str(),
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
            Mode::empty(),
        ) {
            Ok(descriptor) => File::from(descriptor),
            Err(Errno::NOENT) => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        let metadata = file.metadata()?;
        if !metadata.is_file()
            || metadata.uid() != rustix::process::geteuid().as_raw()
            || metadata.mode() & 0o7777 != PRIVATE_FILE_MODE
            || metadata.nlink() > 1
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let mut bytes = Vec::new();
        file.take(RECORD_LIMIT + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > RECORD_LIMIT {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(Some(bytes))
    }

    fn write_generation(
        &self,
        id: &str,
        generation: u64,
        metadata: &Stat,
        provider: Provider,
        directory_name: &str,
    ) -> io::Result<()> {
        let record = format!(
            "{generation} {} {} {} {directory_name}\n",
            metadata.st_dev,
            metadata.st_ino,
            provider.as_str()
        );
        let root = &*self.directory;
        fsync(root)?;
        let sequence = TEMPORARY_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let temporary = format!(".useful-generation.tmp.{}.{sequence}", std::process::id());
        let descriptor = openat(
            root,
            temporary.as_str(),
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
        )?;
        let write = || -> io::Result<()> {
            fchmod(&descriptor, Mode::from_raw_mode(0o600))?;
            let mut file = File::from(descriptor);
            file.write_all(record.as_bytes())?;
            file.sync_all()?;
            Ok(renameat(
                root,
                temporary.as_str(),
                root,
                generation_name(id).as_str(),
            )?)
        };
        let result = write();
        if result.is_err() {
            let _ = unlinkat(root, temporary.as_str(), AtFlags::empty());
        }
        result
    }
}

fn generation_name(id: &str) -> String {
    format!("{GENERATION_PREFIX}{id}")
}

fn same_directory(first: &Stat, second: &Stat) -> bool {
    first.st_dev == second.st_dev && first.st_ino == second.st_ino
}

fn verify_path(path: &Path, identity: &Stat) -> io::Result<()> {
    let opened = open(
        path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    if !same_directory(identity, &fstat(&opened)?) {
        return Err(io::ErrorKind::NotFound.into());
    }
    Ok(())
}

fn session_directory_with_prefix(name: &str, prefix: &str) -> bool {
    name.strip_prefix(prefix)
        .is_some_and(|id| valid_typed_id(id, "rss_"))
}

struct GenerationRecord<'a> {
    identity: GenerationIdentity,
    provider: Provider,
    directory_name: &'a str,
}

fn recorded_generation<'a>(bytes: &'a [u8], id: &str) -> Option<GenerationRecord<'a>> {
    let (identity, mut fields) = generation_fields(bytes)?;
    let provider = Provider::named(fields.next()?)?;
    let directory_name = fields.next()?;
    (fields.next().is_none() && (directory_name == id || valid_typed_id(directory_name, "rss_")))
        .then_some(GenerationRecord {
            identity,
            provider,
            directory_name,
        })
}

struct GenerationIdentity {
    generation: u64,
    device: i128,
    inode: i128,
}

impl GenerationIdentity {
    fn matches(&self, metadata: &Stat) -> bool {
        self.device == i128::from(metadata.st_dev) && self.inode == i128::from(metadata.st_ino)
    }
}

fn generation_fields(
    bytes: &[u8],
) -> Option<(GenerationIdentity, std::str::SplitAsciiWhitespace<'_>)> {
    let mut fields = std::str::from_utf8(bytes).ok()?.split_ascii_whitespace();
    let identity = GenerationIdentity {
        generation: fields.next()?.parse().ok()?,
        device: fields.next()?.parse().ok()?,
        inode: fields.next()?.parse().ok()?,
    };
    valid_generation(identity.generation).then_some((identity, fields))
}

fn remove_entry(parent: &OwnedFd, name: &str) -> io::Result<()> {
    match open_directory_at(parent, name) {
        Ok(directory) => remove_open_directory(parent, name, &directory),
        Err(Errno::NOENT) => Ok(()),
        Err(Errno::NOTDIR | Errno::LOOP) => {
            // This unlinks a non-directory entry itself, including a symlink.
            unlink_file(parent, name)
        }
        Err(error) => Err(error.into()),
    }
}

fn unlink_file(parent: &OwnedFd, name: &str) -> io::Result<()> {
    match unlinkat(parent, name, AtFlags::empty()) {
        Ok(()) => Ok(fsync(parent)?),
        Err(Errno::NOENT) => Ok(()),
        Err(error) => Err(error.into()),
    }
}

fn remove_open_directory(parent: &OwnedFd, name: &str, directory: &OwnedFd) -> io::Result<()> {
    match remove_open_tree_at(parent, name, directory) {
        Ok(()) => Ok(fsync(parent)?),
        Err(RemovalError::Filesystem(error)) => Err(error.into()),
        Err(RemovalError::Replaced) => Err(io::ErrorKind::InvalidInput.into()),
    }
}

pub(super) struct StagingDirectory {
    root: Arc<OwnedFd>,
    name: String,
    directory: Arc<OwnedFd>,
    pending: bool,
}

impl Drop for StagingDirectory {
    fn drop(&mut self) {
        if self.pending {
            let _ = remove_open_directory(&self.root, &self.name, &self.directory);
        }
    }
}

pub(super) struct ProgramDirectory {
    path: PathBuf,
    descriptor: Arc<OwnedFd>,
}

impl ProgramDirectory {
    fn new(path: PathBuf, descriptor: Arc<OwnedFd>) -> io::Result<Self> {
        let directory = Self { path, descriptor };
        directory.checked_path()?;
        Ok(directory)
    }

    pub(super) fn descriptor(&self) -> &Arc<OwnedFd> {
        &self.descriptor
    }

    pub(super) fn checked_path(&self) -> io::Result<&Path> {
        verify_path(&self.path, &fstat(&*self.descriptor)?)?;
        Ok(&self.path)
    }
}
