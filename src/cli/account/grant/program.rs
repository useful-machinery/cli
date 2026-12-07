//! Finding a provider program on the executable search path.

use std::ffi::OsStr;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
/// Resolves `program` on `path` only: the first executable regular file of that name in an
/// absolute `PATH` directory.
pub(super) fn find(path: Option<&OsStr>, program: &str) -> Option<PathBuf> {
    std::env::split_paths(path?)
        .filter(|directory| directory.is_absolute())
        .map(|directory| directory.join(program))
        .find(|candidate| {
            candidate.metadata().is_ok_and(|metadata| {
                metadata.is_file() && metadata.permissions().mode() & 0o111 != 0
            })
        })
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};

    const PROGRAM: &str = "provider-program";

    fn place(directory: &Path, mode: u32) -> PathBuf {
        let program = directory.join(PROGRAM);
        std::fs::write(&program, "#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(mode)).unwrap();
        program
    }

    /// `directory` written relative to the current directory, so that it names the same place.
    fn relative(directory: &Path) -> PathBuf {
        let up: PathBuf = std::env::current_dir()
            .unwrap()
            .components()
            .skip(1)
            .map(|_| "..")
            .collect();
        up.join(directory.strip_prefix("/").unwrap())
    }

    #[test]
    fn the_first_executable_regular_file_in_an_absolute_directory_is_taken() {
        let first = tempfile::tempdir().unwrap();
        let second = tempfile::tempdir().unwrap();
        let expected = place(first.path(), 0o755);
        place(second.path(), 0o755);
        let path = std::env::join_paths([first.path(), second.path()]).unwrap();

        assert_eq!(super::find(Some(&path), PROGRAM), Some(expected));
        assert_eq!(super::find(None, PROGRAM), None);
    }

    #[test]
    fn a_relative_directory_a_directory_of_the_name_and_a_non_executable_file_are_skipped() {
        let in_relative = tempfile::tempdir().unwrap();
        let named_directory = tempfile::tempdir().unwrap();
        let not_executable = tempfile::tempdir().unwrap();
        let executable = tempfile::tempdir().unwrap();
        place(in_relative.path(), 0o755);
        let relative = relative(in_relative.path());
        assert!(relative.is_relative());
        // The relative entry does name an executable program; only its form is refused.
        let mode = relative
            .join(PROGRAM)
            .metadata()
            .unwrap()
            .permissions()
            .mode();
        assert_ne!(mode & 0o111, 0);
        std::fs::create_dir(named_directory.path().join(PROGRAM)).unwrap();
        std::fs::set_permissions(
            named_directory.path().join(PROGRAM),
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        place(not_executable.path(), 0o644);
        let skipped = [
            relative.as_path(),
            named_directory.path(),
            not_executable.path(),
        ];

        let only_skipped = std::env::join_paths(skipped).unwrap();
        assert_eq!(super::find(Some(&only_skipped), PROGRAM), None);

        let expected = place(executable.path(), 0o755);
        let path = std::env::join_paths(skipped.into_iter().chain([executable.path()])).unwrap();
        assert_eq!(super::find(Some(&path), PROGRAM), Some(expected));
    }
}
