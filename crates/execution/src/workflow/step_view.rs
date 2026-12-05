use std::convert::Infallible;
#[cfg(target_os = "linux")]
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::fs::{File, OpenOptions};
use std::io;
#[cfg(target_os = "linux")]
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};
use std::process::Command;
#[cfg(not(target_os = "linux"))]
use std::process::Stdio;

use serde::{Deserialize, Serialize};

/// Hidden roots sent by the runner to its supervised tree runtime.
pub const STEP_VIEW_ROOTS_ENVIRONMENT: &str = "USEFUL_INTERNAL_STEP_VIEW_ROOTS";

/// The directory the runner prepared, as identified by its open handle.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StepViewRoot {
    #[serde(with = "directory_path")]
    path: PathBuf,
    device: u64,
    inode: u64,
}

impl StepViewRoot {
    /// Open a prepared directory without following a symlink at its final component.
    pub fn open(path: &Path) -> io::Result<Self> {
        let directory = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(path)?;
        Self::from_directory(std::path::absolute(path)?, &directory)
    }

    /// Capture the absolute path and identity of a directory the runner already holds.
    pub fn from_directory(path: PathBuf, directory: &File) -> io::Result<Self> {
        let metadata = directory.metadata()?;
        if !path.is_absolute() || !metadata.is_dir() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        Ok(Self {
            path,
            device: metadata.dev(),
            inode: metadata.ino(),
        })
    }
}

mod directory_path {
    use std::ffi::OsString;
    use std::os::unix::ffi::{OsStrExt, OsStringExt};
    use std::path::{Path, PathBuf};

    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub(super) fn serialize<S: Serializer>(path: &Path, serializer: S) -> Result<S::Ok, S::Error> {
        path.as_os_str().as_bytes().serialize(serializer)
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<PathBuf, D::Error> {
        Vec::<u8>::deserialize(deserializer).map(|path| OsString::from_vec(path).into())
    }
}

/// The directories covered for a step, and the directories the step may still open.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StepView {
    hidden: Result<Vec<StepViewRoot>, String>,
    #[serde(with = "directory_paths")]
    pub(super) visible: Vec<PathBuf>,
}

impl Default for StepView {
    fn default() -> Self {
        Self::with_hidden(Vec::new())
    }
}

impl StepView {
    pub(super) fn with_hidden(hidden: Vec<StepViewRoot>) -> Self {
        Self {
            hidden: Ok(hidden),
            visible: Vec::new(),
        }
    }

    pub fn from_environment() -> Option<Self> {
        std::env::var_os(STEP_VIEW_ROOTS_ENVIRONMENT)
            .map(|value| Self::from_encoded_roots(value.as_encoded_bytes()))
    }

    fn from_encoded_roots(value: &[u8]) -> Self {
        Self {
            hidden: serde_json::from_slice(value).map_err(|error| error.to_string()),
            visible: Vec::new(),
        }
    }
}

mod directory_paths {
    use std::ffi::OsString;
    use std::os::unix::ffi::{OsStrExt, OsStringExt};
    use std::path::PathBuf;

    use serde::{Deserialize, Deserializer, Serializer};

    pub(super) fn serialize<S: Serializer>(
        paths: &[PathBuf],
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(paths.iter().map(|path| path.as_os_str().as_bytes()))
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Vec<PathBuf>, D::Error> {
        let paths = Vec::<Vec<u8>>::deserialize(deserializer)?;
        Ok(paths
            .into_iter()
            .map(OsString::from_vec)
            .map(PathBuf::from)
            .collect())
    }
}

#[derive(Debug)]
pub struct StepViewError {
    stage: String,
    error: io::Error,
}

impl StepViewError {
    pub fn stage(&self) -> &str {
        &self.stage
    }

    pub fn raw_os_error(&self) -> Option<i32> {
        self.error.raw_os_error()
    }

    /// Whether the probe reached an isolation prerequisite the host does not provide.
    pub fn is_host_refusal(&self) -> bool {
        matches!(
            self.stage(),
            "platform"
                | "effective_uid"
                | "unshare"
                | "setgroups"
                | "uid_map"
                | "gid_map"
                | "mount_propagation"
                | "mount_proc"
                | "no_new_privileges"
        ) || (matches!(self.stage(), "mount_cover" | "seal_cover")
            && matches!(
                self.raw_os_error(),
                Some(libc::EACCES | libc::ENOSYS | libc::EOPNOTSUPP | libc::EPERM)
            ))
    }
}

impl fmt::Display for StepViewError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}: {}", self.stage, self.error)
    }
}

impl std::error::Error for StepViewError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.error)
    }
}

#[cfg(target_os = "linux")]
const ENVIRONMENT_PREFIX: &str = "USEFUL_INTERNAL_STEP_VIEW_ENV_";

/// Keep program variables inert while the internal executable is still outside the view.
#[cfg(target_os = "linux")]
pub(crate) fn encode_step_environment<K: AsRef<OsStr>, V: AsRef<OsStr>>(
    worker: &mut Command,
    environment: impl IntoIterator<Item = (K, V)>,
) {
    for (key, value) in environment {
        let mut encoded_key = OsString::from(ENVIRONMENT_PREFIX);
        encoded_key.push(key);
        worker.env(encoded_key, value);
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn decode_step_environment() -> impl Iterator<Item = (OsString, OsString)> {
    std::env::vars_os().filter_map(|(key, value)| {
        let name = key.as_bytes().strip_prefix(ENVIRONMENT_PREFIX.as_bytes())?;
        Some((OsString::from_vec(name.to_vec()), value))
    })
}

#[cfg(target_os = "linux")]
pub use linux::{run_step_view_worker, step_view_worker_requested, step_views_supported};

#[cfg(not(target_os = "linux"))]
fn unsupported() -> StepViewError {
    StepViewError {
        stage: "platform".to_owned(),
        error: io::Error::from(io::ErrorKind::Unsupported),
    }
}

#[cfg(not(target_os = "linux"))]
pub fn step_views_supported() -> Result<(), &'static StepViewError> {
    static UNSUPPORTED: std::sync::OnceLock<StepViewError> = std::sync::OnceLock::new();
    Err(UNSUPPORTED.get_or_init(unsupported))
}

#[cfg(not(target_os = "linux"))]
pub fn step_view_worker_requested() -> bool {
    false
}

#[cfg(not(target_os = "linux"))]
pub fn run_step_view_worker() -> ! {
    std::process::exit(1)
}

#[cfg(not(target_os = "linux"))]
impl StepView {
    pub fn launch(
        &self,
        _program: &Command,
        _stdin: Stdio,
        _started: impl FnOnce(),
    ) -> Result<Infallible, StepViewError> {
        Err(unsupported())
    }

    pub fn worker_command(&self, _program: &Command) -> Result<Command, StepViewError> {
        Err(unsupported())
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use std::env;
    use std::ffi::CStr;
    use std::fs::{self, File};
    use std::io::{self, Read, Write};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
    use std::os::unix::fs::MetadataExt as _;
    use std::os::unix::net::UnixStream;
    use std::os::unix::process::{CommandExt, ExitStatusExt};
    use std::path::{Path, PathBuf};
    use std::process::{Command, ExitStatus, Stdio};
    use std::sync::OnceLock;

    use nix::fcntl::{FcntlArg, FdFlag, OFlag, fcntl, open, openat};
    use nix::mount::{MsFlags, mount};
    use nix::sched::{CloneFlags, unshare};
    use nix::sys::prctl::set_no_new_privs;
    use nix::sys::signal::{SigSet, Signal};
    use nix::sys::stat::Mode;
    use nix::unistd::{dup2_stderr, dup2_stdin, dup2_stdout, setsid};
    use rustix::io::Errno;
    use rustix::mount::{
        FsMountFlags, FsOpenFlags, MountAttrFlags, MoveMountFlags, fsconfig_create,
        fsconfig_set_string, fsmount, fsopen, move_mount,
    };
    use rustix::process::{Pid, WaitOptions, getegid, geteuid, wait};
    use serde::{Deserialize, Serialize};

    use super::{
        Infallible, StepView, StepViewError, StepViewRoot, decode_step_environment,
        encode_step_environment,
    };

    const WORKER: &str = "USEFUL_INTERNAL_STEP_VIEW_WORKER";
    const VIEW: &str = "USEFUL_INTERNAL_STEP_VIEW_SPEC";
    const REPORT: &str = "USEFUL_INTERNAL_STEP_VIEW_REPORT";
    const PROGRAM_DIRECTORY: &str = "USEFUL_INTERNAL_STEP_VIEW_PROGRAM_DIRECTORY";
    const LAUNCHER: &str = "launcher";
    const INIT: &str = "init";
    const COVER_FLAGS: MsFlags = MsFlags::MS_NOSUID
        .union(MsFlags::MS_NODEV)
        .union(MsFlags::MS_NOEXEC);
    const DIRECTORY_FLAGS: OFlag = OFlag::O_PATH
        .union(OFlag::O_DIRECTORY)
        .union(OFlag::O_NOFOLLOW)
        .union(OFlag::O_CLOEXEC);

    #[derive(Deserialize, Serialize)]
    pub(super) struct WorkerError {
        pub(super) stage: String,
        pub(super) errno: Option<i32>,
        diagnostic: String,
    }

    fn at<T, E: Into<io::Error>>(
        stage: &'static str,
        result: Result<T, E>,
    ) -> Result<T, StepViewError> {
        result.map_err(|error| StepViewError {
            stage: stage.to_owned(),
            error: error.into(),
        })
    }

    pub fn step_views_supported() -> Result<(), &'static StepViewError> {
        static SUPPORT: OnceLock<Result<(), StepViewError>> = OnceLock::new();
        SUPPORT.get_or_init(probe).as_ref().map(|&()| ())
    }

    fn probe() -> Result<(), StepViewError> {
        let directory = at("probe_directory", tempfile::tempdir())?;
        let root = at("probe_directory", StepViewRoot::open(directory.path()))?;
        let mut command = launcher_command(&StepView::with_hidden(vec![root]), None)?;
        let output = at("probe", command.stdin(Stdio::null()).output())?;
        if output.status.success() {
            return Ok(());
        }
        match serde_json::from_slice::<WorkerError>(&output.stderr) {
            Ok(error) => Err(StepViewError {
                stage: error.stage,
                error: error.errno.map_or_else(
                    || io::Error::other(error.diagnostic),
                    io::Error::from_raw_os_error,
                ),
            }),
            Err(_) => at(
                "probe",
                Err(io::Error::other(format!("worker exited {}", output.status))),
            ),
        }
    }

    pub fn step_view_worker_requested() -> bool {
        crate::process::record_internal_worker_dispatch();
        matches!(env::var(WORKER).as_deref(), Ok(LAUNCHER | INIT))
    }

    pub fn run_step_view_worker() -> ! {
        let result = match env::var(WORKER).as_deref() {
            Ok(LAUNCHER) => run_launcher_worker(),
            Ok(INIT) => run_init_worker(),
            _ => at("worker_role", Err(Errno::INVAL)),
        };
        match result {
            Ok(()) => std::process::exit(0),
            Err(error) => {
                let _ = serde_json::to_writer(
                    io::stderr().lock(),
                    &WorkerError {
                        errno: error.raw_os_error(),
                        diagnostic: error.error.to_string(),
                        stage: error.stage,
                    },
                );
                std::process::exit(1);
            }
        }
    }

    impl StepView {
        /// Turn a cleared-environment program into the launcher. Apply stdio and any
        /// descriptor-bound working directory to the returned command.
        pub fn worker_command(&self, program: &Command) -> Result<Command, StepViewError> {
            launcher_command(self, Some(program))
        }

        /// Become the launcher of a program with an explicitly supplied environment. Call
        /// `started` only after exec succeeds, then exit as the program did.
        pub fn launch(
            &self,
            program: &Command,
            stdin: Stdio,
            started: impl FnOnce(),
        ) -> Result<Infallible, StepViewError> {
            launch(self, Some(program), stdin, started)
        }
    }

    fn launcher_command(
        view: &StepView,
        program: Option<&Command>,
    ) -> Result<Command, StepViewError> {
        let mut command = internal_command(LAUNCHER, program)?;
        command.env(VIEW, at("encode_view", serde_json::to_string(view))?);
        Ok(command)
    }

    fn internal_command(role: &str, program: Option<&Command>) -> Result<Command, StepViewError> {
        let executable = at(
            "worker_executable",
            crate::process::internal_worker_executable(),
        )?;
        let mut command = Command::new(executable);
        command.env_clear().env(WORKER, role);
        if let Some(program) = program {
            command.arg(program.get_program()).args(program.get_args());
            encode_step_environment(
                &mut command,
                program
                    .get_envs()
                    .filter_map(|(key, value)| Some((key, value?))),
            );
            if let Some(directory) = program.get_current_dir() {
                command.env(PROGRAM_DIRECTORY, directory);
            }
        }
        Ok(command)
    }

    fn worker_program() -> Option<Command> {
        let mut arguments = env::args_os().skip(1);
        let mut program = Command::new(arguments.next()?);
        program
            .args(arguments)
            .env_clear()
            .envs(decode_step_environment());
        if let Some(directory) = env::var_os(PROGRAM_DIRECTORY) {
            program.current_dir(directory);
        }
        Some(program)
    }

    fn run_launcher_worker() -> Result<(), StepViewError> {
        let view = at("decode_view", env::var(VIEW).map_err(io::Error::other))?;
        let view = at("decode_view", serde_json::from_str(&view))?;
        match launch(&view, worker_program().as_ref(), Stdio::inherit(), || {}) {
            Ok(impossible) => match impossible {},
            Err(error) => Err(error),
        }
    }

    struct Cover {
        path: PathBuf,
        directory: File,
        visible: Vec<PathBuf>,
    }

    #[cfg(test)]
    pub(super) fn preflight(view: &StepView) -> Result<(), StepViewError> {
        prepare_covers(view).map(drop)
    }

    fn prepare_covers(view: &StepView) -> Result<Vec<Cover>, StepViewError> {
        let roots = at(
            "hidden_directory",
            view.hidden
                .as_ref()
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error.clone())),
        )?;
        let mut covers: Vec<Cover> = Vec::new();
        let cwd = at("working_directory", env::current_dir())?;
        for root in roots {
            if !root.path.is_absolute() {
                return at("hidden_directory", Err(Errno::INVAL));
            }
            let path = at("hidden_directory", fs::canonicalize(&root.path))?;
            if path == Path::new("/")
                || cwd.starts_with(&path)
                || covers
                    .iter()
                    .any(|other| other.path.starts_with(&path) || path.starts_with(&other.path))
            {
                return at("hidden_directory", Err(Errno::INVAL));
            }
            let directory = File::from(at(
                "hidden_directory",
                open(&path, DIRECTORY_FLAGS, Mode::empty()),
            )?);
            let metadata = at("hidden_directory", directory.metadata())?;
            if metadata.dev() != root.device || metadata.ino() != root.inode {
                return at("hidden_directory", Err(Errno::STALE));
            }
            covers.push(Cover {
                path,
                directory,
                visible: Vec::new(),
            });
        }
        for path in &view.visible {
            let path = at("visible_directory", fs::canonicalize(path))?;
            let Some((cover, relative)) = covers.iter_mut().find_map(|cover| {
                let relative = path.strip_prefix(&cover.path).ok()?;
                (!relative.as_os_str().is_empty()).then_some((cover, relative))
            }) else {
                return at("visible_directory", Err(Errno::INVAL));
            };
            if cover
                .visible
                .iter()
                .any(|target| relative.starts_with(target))
            {
                continue;
            }
            cover.visible.retain(|target| !target.starts_with(relative));
            cover.visible.push(relative.to_owned());
        }
        Ok(covers)
    }

    fn open_visible_directory(root: &File, relative: &Path) -> Result<OwnedFd, StepViewError> {
        let mut components = relative.iter();
        let name = at(
            "open_visible_directory",
            components.next().ok_or(Errno::INVAL),
        )?;
        let mut directory = at(
            "open_visible_directory",
            openat(root, name, DIRECTORY_FLAGS, Mode::empty()),
        )?;
        for name in components {
            directory = at(
                "open_visible_directory",
                openat(&directory, name, DIRECTORY_FLAGS, Mode::empty()),
            )?;
        }
        Ok(directory)
    }

    fn descriptor_path(descriptor: &impl AsRawFd) -> PathBuf {
        PathBuf::from(format!("/proc/self/fd/{}", descriptor.as_raw_fd()))
    }

    fn mount_cover(root: &File) -> Result<OwnedFd, Errno> {
        let filesystem = fsopen("tmpfs", FsOpenFlags::FSOPEN_CLOEXEC)?;
        fsconfig_set_string(&filesystem, "mode", "0700")?;
        fsconfig_set_string(&filesystem, "size", "1m")?;
        fsconfig_create(&filesystem)?;
        let cover = fsmount(
            &filesystem,
            FsMountFlags::FSMOUNT_CLOEXEC,
            MountAttrFlags::MOUNT_ATTR_NOSUID
                | MountAttrFlags::MOUNT_ATTR_NODEV
                | MountAttrFlags::MOUNT_ATTR_NOEXEC,
        )?;
        move_mount(
            &cover,
            "",
            root,
            "",
            MoveMountFlags::MOVE_MOUNT_F_EMPTY_PATH | MoveMountFlags::MOVE_MOUNT_T_EMPTY_PATH,
        )?;
        Ok(cover)
    }

    fn isolate(view: &StepView) -> Result<(), StepViewError> {
        let uid = geteuid().as_raw();
        let gid = getegid().as_raw();
        // Executing the init as a non-root user drops its namespace capabilities.
        if uid == 0 {
            return at("effective_uid", Err(Errno::PERM));
        }
        at(
            "unshare",
            unshare(CloneFlags::CLONE_NEWUSER | CloneFlags::CLONE_NEWNS | CloneFlags::CLONE_NEWPID),
        )?;
        at("setgroups", fs::write("/proc/self/setgroups", "deny"))?;
        at(
            "uid_map",
            fs::write("/proc/self/uid_map", format!("{uid} {uid} 1")),
        )?;
        at(
            "gid_map",
            fs::write("/proc/self/gid_map", format!("{gid} {gid} 1")),
        )?;
        at(
            "mount_propagation",
            mount(
                None::<&str>,
                "/",
                None::<&str>,
                MsFlags::MS_REC | MsFlags::MS_SLAVE,
                None::<&str>,
            ),
        )?;
        // The verified descriptors must address the mounts in this namespace.
        for cover in prepare_covers(view)? {
            let bindings = cover
                .visible
                .into_iter()
                .map(|path| {
                    open_visible_directory(&cover.directory, &path)
                        .map(|directory| (path, directory))
                })
                .collect::<Result<Vec<_>, _>>()?;
            let mounted = at("mount_cover", mount_cover(&cover.directory))?;
            let root = descriptor_path(&mounted);
            for (relative, directory) in bindings {
                let target = root.join(relative);
                at("create_bind_target", fs::create_dir_all(&target))?;
                let source = descriptor_path(&directory);
                at(
                    "mount_visible_directory",
                    mount(
                        Some(source.as_path()),
                        target.as_path(),
                        None::<&str>,
                        MsFlags::MS_BIND | MsFlags::MS_REC,
                        None::<&str>,
                    ),
                )?;
            }
            at(
                "seal_cover",
                mount(
                    None::<&str>,
                    root.as_path(),
                    None::<&str>,
                    COVER_FLAGS | MsFlags::MS_REMOUNT | MsFlags::MS_RDONLY,
                    None::<&str>,
                ),
            )?;
        }
        at("no_new_privileges", set_no_new_privs())?;
        Ok(())
    }

    fn inherited_descriptors() -> Result<Vec<RawFd>, StepViewError> {
        let entries = at("descriptor_table", fs::read_dir("/proc/self/fd"))?;
        let mut descriptors = Vec::new();
        for entry in entries {
            let name = at("descriptor_table", entry)?.file_name();
            if let Some(fd) = name.to_str().and_then(|name| name.parse().ok())
                && fd > libc::STDERR_FILENO
            {
                descriptors.push(fd);
            }
        }
        Ok(descriptors)
    }

    fn launch(
        view: &StepView,
        program: Option<&Command>,
        stdin: Stdio,
        started: impl FnOnce(),
    ) -> Result<Infallible, StepViewError> {
        // Resolve the worker using the host /proc before replacing it in the init.
        let mut init = internal_command(INIT, program)?;
        isolate(view)?;
        let inherited = inherited_descriptors()?;
        let (mut report, init_report) = at("report_socket", UnixStream::pair())?;
        init.stdin(stdin)
            .env(REPORT, init_report.as_raw_fd().to_string());
        configure_init(&mut init, init_report, inherited);
        let spawn = init.spawn();
        // The parent must own only its side of the socket to observe a closed channel.
        drop(init);
        let mut child = match spawn {
            Ok(child) => child,
            Err(error) => {
                return match read_number(&mut report) {
                    Ok(errno) => at("mount_proc", Err(io::Error::from_raw_os_error(errno))),
                    Err(_) => at("start_init", Err(error)),
                };
            }
        };

        // The init waits for this byte, so the launcher masks only its own signals and
        // cannot lose an interrupt sent as soon as the program becomes observable.
        let ready = (|| {
            let mut signals = SigSet::empty();
            for signal in [
                Signal::SIGINT,
                Signal::SIGTERM,
                Signal::SIGHUP,
                Signal::SIGQUIT,
            ] {
                signals.add(signal);
            }
            at("block_signals", signals.thread_block())?;
            at("authorize_start", report.write_all(&[1]))?;
            let errno = at("wait_for_start", read_number(&mut report))?;
            if errno != 0 {
                return at("start_program", Err(io::Error::from_raw_os_error(errno)));
            }
            Ok(())
        })();
        if let Err(error) = ready {
            drop(report);
            let _ = child.wait();
            return Err(error);
        }
        started();
        match read_number(&mut report) {
            Ok(raw) => {
                let status = ExitStatus::from_raw(raw);
                if let Some(code) = status.code() {
                    std::process::exit(code);
                }
                exit_by_signal(status.signal().unwrap_or(libc::SIGKILL));
            }
            Err(_) => exit_by_signal(libc::SIGKILL),
        }
    }

    #[allow(
        unsafe_code,
        reason = "the init must mount proc and keep only the report descriptor after fork and before exec"
    )]
    fn configure_init(command: &mut Command, report: UnixStream, inherited: Vec<RawFd>) {
        // SAFETY: Each operation in the hook is a system call using pre-existing
        // descriptors and C strings, with errors handled without allocating.
        unsafe {
            command.pre_exec(move || {
                for &fd in &inherited {
                    if fd != report.as_raw_fd()
                        && libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) == -1
                    {
                        let error = io::Error::last_os_error();
                        // The descriptor for the completed directory scan is already closed.
                        if error.raw_os_error() != Some(libc::EBADF) {
                            return Err(error);
                        }
                    }
                }
                if let Err(error) = mount(
                    Some(c"proc"),
                    c"/proc",
                    Some(c"proc"),
                    COVER_FLAGS,
                    None::<&CStr>,
                ) {
                    let _ = (&report).write_all(&(error as i32).to_ne_bytes());
                    return Err(error.into());
                }
                fcntl(&report, FcntlArg::F_SETFD(FdFlag::empty()))?;
                Ok(())
            });
        }
    }

    fn run_init_worker() -> Result<(), StepViewError> {
        let fd = at(
            "report_descriptor",
            env::var(REPORT).map_err(io::Error::other),
        )?;
        let fd = at("report_descriptor", fd.parse().map_err(io::Error::other))?;
        let mut report = at("report_descriptor", open_report_socket(fd))?;
        let mut start = [0];
        at("authorize_start", report.read_exact(&mut start))?;
        if start != [1] {
            return at("authorize_start", Err(Errno::PROTO));
        }

        let Some(mut program) = worker_program() else {
            at("report_start", report.write_all(&0_i32.to_ne_bytes()))?;
            return at("report_exit", report.write_all(&0_i32.to_ne_bytes()));
        };
        let child = match program.spawn() {
            Ok(child) => child,
            Err(error) => {
                let errno = error.raw_os_error().unwrap_or(libc::EINVAL);
                return at("report_start", report.write_all(&errno.to_ne_bytes()));
            }
        };
        let _ = report.write_all(&0_i32.to_ne_bytes());

        // Keep reaping for descendants that left the step's process group, without
        // keeping their inherited stdio open on our own account.
        let null = at(
            "detach_streams",
            File::options().read(true).write(true).open("/dev/null"),
        )?;
        at("detach_streams", dup2_stdin(&null))?;
        at("detach_streams", dup2_stdout(&null))?;
        at("detach_streams", dup2_stderr(&null))?;
        drop(null);
        at("detach_session", setsid())?;
        let pid = i32::try_from(child.id()).ok().and_then(Pid::from_raw);
        reap_children(pid, report)
    }

    fn reap_children(pid: Option<Pid>, report: UnixStream) -> Result<(), StepViewError> {
        let mut primary = pid.map(|pid| (pid, report));
        loop {
            match wait(WaitOptions::empty()) {
                Ok(Some((child, status))) => {
                    if primary.as_ref().is_some_and(|(pid, _)| child == *pid)
                        && let Some((_, mut report)) = primary.take()
                    {
                        let _ = report.write_all(&status.as_raw().to_ne_bytes());
                    }
                }
                Ok(None) | Err(Errno::INTR) => {}
                Err(Errno::CHILD) => return Ok(()),
                Err(error) => return at("reap_children", Err(error)),
            }
        }
    }

    fn read_number(report: &mut UnixStream) -> io::Result<i32> {
        let mut bytes = [0; size_of::<i32>()];
        report.read_exact(&mut bytes)?;
        Ok(i32::from_ne_bytes(bytes))
    }

    #[allow(
        unsafe_code,
        reason = "adopt a private duplicate of the init report descriptor and mark the inherited descriptor close-on-exec"
    )]
    fn open_report_socket(fd: RawFd) -> io::Result<UnixStream> {
        if fd < 3 {
            return Err(io::Error::from_raw_os_error(libc::EBADF));
        }
        // SAFETY: fcntl takes a raw descriptor and validates it. F_DUPFD_CLOEXEC
        // returns a fresh descriptor whose sole owner is this function.
        unsafe {
            if libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) == -1 {
                return Err(io::Error::last_os_error());
            }
            let duplicate = libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 3);
            if duplicate == -1 {
                return Err(io::Error::last_os_error());
            }
            // This descriptor was passed specifically for the private report channel.
            libc::close(fd);
            Ok(UnixStream::from(OwnedFd::from_raw_fd(duplicate)))
        }
    }

    #[allow(
        unsafe_code,
        reason = "mirror the program's terminating signal, including signals Rust ignores at startup"
    )]
    fn exit_by_signal(signal: libc::c_int) -> ! {
        // SAFETY: The signal is the numeric signal from a kernel wait status or SIGKILL.
        // The process is single-threaded and the mask is local to this call.
        unsafe {
            libc::signal(signal, libc::SIG_DFL);
            let mut mask = std::mem::zeroed();
            libc::sigemptyset(&mut mask);
            libc::sigaddset(&mut mask, signal);
            libc::sigprocmask(libc::SIG_UNBLOCK, &mask, std::ptr::null_mut());
            libc::raise(signal);
        }
        std::process::exit(128 + signal);
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests;
