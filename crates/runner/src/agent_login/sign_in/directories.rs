//! Private Claude Code directories and the runner's separate generation records.

use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};

use super::wire::valid_generation;
use crate::agent_login::directory::{
    LoginDirectory, ensure_private_directory, remove_file, write_file,
};
use crate::enrollment::{read_private_file_if_present, sync_directory_io};

const GENERATION_PREFIX: &str = ".generation-";
const STAGING_PREFIX: &str = ".staging-";
const PREVIOUS_PREFIX: &str = ".previous-";

pub(super) struct SignInDirectories {
    directory: LoginDirectory,
    root: PathBuf,
}

pub(super) struct StoredSignIn {
    pub(super) id: String,
    pub(super) generation: u64,
    pub(super) path: PathBuf,
}

impl SignInDirectories {
    pub(super) fn new(directory: LoginDirectory) -> Self {
        let root = directory.path().join("sign-ins");
        Self { directory, root }
    }

    pub(super) fn stage(&self, session_id: &str) -> io::Result<StagingDirectory> {
        ensure_private_directory(self.directory.path())?;
        ensure_private_directory(&self.root)?;
        let path = self.root.join(format!("{STAGING_PREFIX}{session_id}"));
        self.directory.remove_tree(&path)?;
        ensure_private_directory(&path)?;
        Ok(StagingDirectory {
            directory: self.directory.clone(),
            path,
        })
    }

    pub(super) fn stored(&self) -> io::Result<Vec<StoredSignIn>> {
        let Some(entries) = self.entries()? else {
            return Ok(Vec::new());
        };
        let mut stored = Vec::new();
        for entry in entries {
            let entry = entry?;
            let Some(id) = entry.file_name().into_string().ok() else {
                continue;
            };
            if !useful_support::valid_typed_id(&id, "rsi_") || !entry.file_type()?.is_dir() {
                continue;
            }
            stored.extend(self.installed(&id)?);
        }
        stored.sort_by(|first, second| first.id.cmp(&second.id));
        Ok(stored)
    }

    pub(super) fn clear_interrupted_staging(&self) -> io::Result<()> {
        self.clear_staging_with_prefix(STAGING_PREFIX)
    }

    pub(super) fn clear_previous(&self) -> io::Result<()> {
        self.clear_staging_with_prefix(PREVIOUS_PREFIX)
    }

    fn clear_staging_with_prefix(&self, prefix: &str) -> io::Result<()> {
        let Some(entries) = self.entries()? else {
            return Ok(());
        };
        for entry in entries {
            let entry = entry?;
            if entry.file_name().to_str().is_some_and(|name| {
                name.strip_prefix(prefix)
                    .is_some_and(|id| useful_support::valid_typed_id(id, "rss_"))
            }) {
                self.directory.remove_tree(&entry.path())?;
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
    ) -> io::Result<()> {
        let destination = self.root.join(id);
        let backup = self.root.join(format!("{PREVIOUS_PREFIX}{session_id}"));
        let metadata = fs::symlink_metadata(&stage.path)?;
        if !metadata.is_dir() {
            return Err(io::ErrorKind::NotADirectory.into());
        }
        let record = format!("{generation} {} {}\n", metadata.dev(), metadata.ino());

        let had_previous = match fs::rename(&destination, &backup) {
            Ok(()) => true,
            Err(error) if error.kind() == io::ErrorKind::NotFound => false,
            Err(error) => return Err(error),
        };
        let promote = || -> io::Result<()> {
            fs::rename(&stage.path, &destination)?;
            if let Err(error) = sync_directory_io(&self.root).and_then(|()| {
                write_file(
                    &self.generation_path(id),
                    record.as_bytes(),
                    ".useful-generation.tmp",
                )
            }) {
                fs::rename(&destination, &stage.path)?;
                return Err(error);
            }
            Ok(())
        };
        if let Err(error) = promote() {
            if had_previous {
                fs::rename(&backup, &destination)?;
            }
            return Err(error);
        }
        Ok(())
    }

    pub(super) fn path(&self, id: &str) -> PathBuf {
        self.root.join(id)
    }

    pub(super) fn installed(&self, id: &str) -> io::Result<Option<StoredSignIn>> {
        let path = self.path(id);
        let metadata = match fs::symlink_metadata(&path) {
            Ok(metadata) if metadata.is_dir() => metadata,
            Ok(_) => return Ok(None),
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        let record = read_private_file_if_present(&self.generation_path(id), 100)
            .map_err(io::Error::other)?;
        Ok(record
            .and_then(|bytes| recorded_generation(&bytes, &metadata))
            .map(|generation| StoredSignIn {
                id: id.to_owned(),
                generation,
                path,
            }))
    }

    pub(super) fn remove(&self, id: &str) -> io::Result<()> {
        self.directory.remove_tree(&self.path(id))?;
        remove_file(&self.generation_path(id))
    }

    fn generation_path(&self, id: &str) -> PathBuf {
        self.root.join(format!("{GENERATION_PREFIX}{id}"))
    }

    fn entries(&self) -> io::Result<Option<fs::ReadDir>> {
        for path in [self.directory.path(), self.root.as_path()] {
            match fs::symlink_metadata(path) {
                Ok(metadata) if metadata.is_dir() => {}
                Ok(_) => return Err(io::ErrorKind::NotADirectory.into()),
                Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
                Err(error) => return Err(error),
            }
        }
        fs::read_dir(&self.root).map(Some)
    }
}

fn recorded_generation(bytes: &[u8], metadata: &fs::Metadata) -> Option<u64> {
    let mut fields = std::str::from_utf8(bytes).ok()?.split_ascii_whitespace();
    let generation: u64 = fields.next()?.parse().ok()?;
    let device: u64 = fields.next()?.parse().ok()?;
    let inode: u64 = fields.next()?.parse().ok()?;
    // A generation belongs to the directory installed with it, even if the
    // runner stopped partway through replacing that directory.
    (valid_generation(generation)
        && device == metadata.dev()
        && inode == metadata.ino()
        && fields.next().is_none())
    .then_some(generation)
}

pub(super) struct StagingDirectory {
    directory: LoginDirectory,
    path: PathBuf,
}

impl StagingDirectory {
    pub(super) fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for StagingDirectory {
    fn drop(&mut self) {
        let _ = self.directory.remove_tree(&self.path);
    }
}
