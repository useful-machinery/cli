//! Private agent sign-in directories and the runner's separate generation records.

use std::fs::File;
use std::io::{self, Read as _, Write as _};
use std::os::fd::OwnedFd;
use std::os::unix::fs::MetadataExt as _;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use rustix::fs::{
    AtFlags, Dir, FileType, Mode, OFlags, Stat, fchmod, fstat, fsync, open, openat, renameat,
    statat, unlinkat,
};
use rustix::io::Errno;
use useful_execution::{RemovalError, StepViewRoot, open_directory_at, remove_open_tree_at};

use super::wire::{Provider, valid_generation};
use crate::agent_login::directory::{DIRECTORY, LoginDirectory, ensure_private_directory_at};

const SIGN_INS: &str = "sign-ins";
const GENERATION_PREFIX: &str = ".generation-";
const STAGING_PREFIX: &str = ".staging-";
const PREVIOUS_PREFIX: &str = ".previous-";
const RECORD_LIMIT: u64 = 100;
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
        let name = format!("{STAGING_PREFIX}{session_id}");
        remove_entry(&self.directory, &name)?;
        let opened = ensure_private_directory_at(&self.directory, &name)?;
        Ok(StagingDirectory {
            root: Arc::clone(&self.directory),
            name,
            directory: Arc::new(opened),
        })
    }

    #[cfg(test)]
    pub(super) fn staging_path(&self, session_id: &str) -> PathBuf {
        self.root.join(format!("{STAGING_PREFIX}{session_id}"))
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
            if let Ok(Some(directory)) = self.open_installed(id)
                && let Ok(metadata) = fstat(&*directory)
                && let Ok(Some(bytes)) = self.read_generation(id)
                && let Some((generation, mut fields)) = generation_fields(&bytes, &metadata)
                && fields.next().is_none()
            {
                legacy.push((id.to_owned(), generation, metadata));
            }
            Ok(())
        })?;
        for (id, generation, metadata) in legacy {
            self.write_generation(&id, generation, &metadata, Provider::ClaudeCode)?;
        }
        Ok(())
    }

    fn for_each_sign_in(&self, mut visit: impl FnMut(&str) -> io::Result<()>) -> io::Result<()> {
        for entry in Dir::read_from(&*self.directory)? {
            let entry = entry?;
            if let Ok(id) = entry.file_name().to_str()
                && useful_support::valid_typed_id(id, "rsi_")
            {
                visit(id)?;
            }
        }
        Ok(())
    }

    pub(super) fn clear_interrupted_staging(&self) -> io::Result<()> {
        self.clear_staging_with_prefix(STAGING_PREFIX)
    }

    pub(super) fn clear_previous(&self) -> io::Result<()> {
        self.clear_staging_with_prefix(PREVIOUS_PREFIX)
    }

    fn clear_staging_with_prefix(&self, prefix: &str) -> io::Result<()> {
        for entry in Dir::read_from(&*self.directory)? {
            let entry = entry?;
            if let Ok(name) = entry.file_name().to_str()
                && name
                    .strip_prefix(prefix)
                    .is_some_and(|id| useful_support::valid_typed_id(id, "rss_"))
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
        stage: &StagingDirectory,
        session_id: &str,
        id: &str,
        generation: u64,
        provider: Provider,
    ) -> io::Result<()> {
        let root = &*self.directory;
        let metadata = fstat(&*stage.directory)?;
        let named = statat(root, stage.name.as_str(), AtFlags::SYMLINK_NOFOLLOW)?;
        if !Arc::ptr_eq(&self.directory, &stage.root)
            || FileType::from_raw_mode(named.st_mode) != FileType::Directory
            || !same_directory(&metadata, &named)
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let backup = format!("{PREVIOUS_PREFIX}{session_id}");
        let had_previous = match renameat(root, id, root, backup.as_str()) {
            Ok(()) => true,
            Err(Errno::NOENT) => false,
            Err(error) => return Err(error.into()),
        };
        let promote = || -> io::Result<()> {
            renameat(root, stage.name.as_str(), root, id)?;
            if let Err(error) = self.write_generation(id, generation, &metadata, provider) {
                renameat(root, id, root, stage.name.as_str())?;
                return Err(error);
            }
            Ok(())
        };
        if let Err(error) = promote() {
            if had_previous {
                renameat(root, backup.as_str(), root, id)?;
            }
            return Err(error);
        }
        Ok(())
    }

    pub(super) fn path(&self, id: &str) -> PathBuf {
        self.root.join(id)
    }

    /// The step receives a pathname rather than the store's descriptor. A
    /// relocated store can still be maintained, but its old path cannot be leased.
    pub(super) fn visible_path(&self, stored: &StoredSignIn) -> io::Result<PathBuf> {
        let path = self.path(&stored.id);
        let opened = open(
            &path,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        if !same_directory(&stored.identity, &fstat(&opened)?) {
            return Err(io::ErrorKind::NotFound.into());
        }
        Ok(path)
    }

    pub(super) fn open_installed(&self, id: &str) -> io::Result<Option<Arc<OwnedFd>>> {
        match open_directory_at(&self.directory, id) {
            Ok(directory) => Ok(Some(Arc::new(directory))),
            Err(Errno::NOENT | Errno::NOTDIR | Errno::LOOP) => Ok(None),
            Err(error) => Err(error.into()),
        }
    }

    pub(super) fn installed(&self, id: &str) -> io::Result<Option<StoredSignIn>> {
        let Some(directory) = self.open_installed(id)? else {
            return Ok(None);
        };
        let metadata = fstat(&*directory)?;
        let record = self.read_generation(id)?;
        Ok(record
            .and_then(|bytes| recorded_generation(&bytes, &metadata))
            .map(|(generation, provider)| StoredSignIn {
                id: id.to_owned(),
                generation,
                provider,
                identity: metadata,
            }))
    }

    /// Status opens only the directories of programs about to run. The
    /// inventory need not hold a descriptor for every sign-in at once.
    pub(super) fn open_stored(&self, stored: &StoredSignIn) -> io::Result<Option<Arc<OwnedFd>>> {
        let Some(directory) = self.open_installed(&stored.id)? else {
            return Ok(None);
        };
        let opened = fstat(&*directory)?;
        Ok(same_directory(&stored.identity, &opened).then_some(directory))
    }

    pub(super) fn remove(&self, id: &str) -> io::Result<()> {
        remove_entry(&self.directory, id)?;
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
    ) -> io::Result<()> {
        let record = format!(
            "{generation} {} {} {}\n",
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
            renameat(root, temporary.as_str(), root, generation_name(id).as_str())?;
            Ok(fsync(root)?)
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

fn recorded_generation(bytes: &[u8], metadata: &Stat) -> Option<(u64, Provider)> {
    let (generation, mut fields) = generation_fields(bytes, metadata)?;
    let provider = Provider::named(fields.next()?)?;
    fields.next().is_none().then_some((generation, provider))
}

fn generation_fields<'a>(
    bytes: &'a [u8],
    metadata: &Stat,
) -> Option<(u64, std::str::SplitAsciiWhitespace<'a>)> {
    let mut fields = std::str::from_utf8(bytes).ok()?.split_ascii_whitespace();
    let generation: u64 = fields.next()?.parse().ok()?;
    // A generation belongs to the directory installed with it, even if the
    // runner stopped partway through replacing that directory.
    (valid_generation(generation)
        && fields.next()?.parse().ok() == Some(metadata.st_dev)
        && fields.next()?.parse().ok() == Some(metadata.st_ino))
    .then_some((generation, fields))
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
}

impl StagingDirectory {
    pub(super) fn directory(&self) -> Arc<OwnedFd> {
        Arc::clone(&self.directory)
    }
}

impl Drop for StagingDirectory {
    fn drop(&mut self) {
        let _ = remove_open_directory(&self.root, &self.name, &self.directory);
    }
}
