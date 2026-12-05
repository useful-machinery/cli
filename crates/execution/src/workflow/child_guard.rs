use std::ffi::{OsStr, OsString};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
#[cfg(target_os = "linux")]
use std::os::fd::AsRawFd;
use std::os::fd::OwnedFd;
use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::{CommandExt as _, ExitStatusExt as _};
use std::path::{Path, PathBuf};
use std::process::{ExitStatus, Stdio};
use std::sync::mpsc;
use std::time::Duration;

use rustix::io::Errno;
use rustix::process::{
    Pid, Signal, WaitId, WaitIdOptions, WaitOptions, getpid, getppid, kill_process,
    kill_process_group, waitid, waitpid,
};
use serde::{Deserialize, Serialize};
use tokio::process::{Child, ChildStderr, ChildStdout, Command};

use super::super::ExecutionOutcome;
use crate::process::start_in_new_session;

use super::cancellation::{CancellationFlag, MAXIMUM_CANCELLATION_GRACE};
use super::process_group::{
    AuthenticatedProcessGroup, AuthenticatedSignalResult, LeaderState, ProcessIdentityInspector,
    ProcessIdentityObservation, SystemProcessIdentityInspector, capture_process_group_identity,
    continue_authenticated_process_group, process_group_is_quiescent,
    system_process_identity_observation, terminate_authenticated_process_group,
    terminate_authenticated_process_group_with,
};
#[cfg(not(target_os = "linux"))]
use super::socket_alias::SOCKET_ALIAS_ROOT;
#[cfg(any(not(target_os = "linux"), test))]
use super::socket_alias::{
    SOCKET_ALIAS_NAME, create_socket_alias_retry, random_socket_alias_directory,
    remove_socket_alias,
};
use super::step_view::StepView;
#[cfg(target_os = "linux")]
use super::step_view::{decode_step_environment, encode_step_environment};

const INTERNAL_WORKER_ENVIRONMENT: &str = "USEFUL_INTERNAL_CHILD_GUARD_WORKER";
const INTERNAL_ROOT_ENVIRONMENT: &str = "USEFUL_INTERNAL_CHILD_GUARD_ROOT";
const INTERNAL_PARENT_ENVIRONMENT: &str = "USEFUL_INTERNAL_CHILD_GUARD_PARENT";
const GUARD_WORKER: &str = "guard-v1";
const LEADER_WORKER: &str = "leader-v1";
const CONTINUE: u8 = b'C';
const TERMINATE: u8 = b'K';
const MANIFEST_FILE: &str = "launch.json";
const READY_FILE: &str = "ready.json";
const RELEASED_FILE: &str = "released";
const QUIESCED_FILE: &str = "quiesced";
const EXEC_BOUNDARY_SOCKET: &str = "exec.sock";
const STANDARD_INPUT_SOCKET: &str = "stdin.sock";
const EXEC_FAILURE_FILE: &str = "exec.failure";
const STATUS_FILE: &str = "status";
const WORKER_FAILURE_FILE: &str = "worker.failure";
const ACTIVITY_LOCK_FILE: &str = ".activity.lock";
/// Passed by the runner to its tree commands so their workflow guards use the same lock.
pub const RUNNER_CHILDREN_LOCK_ENVIRONMENT: &str = "USEFUL_RUNNER_CHILDREN_LOCK";
const TEMPORARY_DIRECTORY_PREFIX: &str = "scherzo-child-guard-v1-";
const WORKER_POLL_INTERVAL: Duration = Duration::from_millis(5);
const UNREADY_GUARD_GRACE: Duration = Duration::from_secs(1);
const WORKER_BOUNDARY_TIMEOUT: Duration = MAXIMUM_CANCELLATION_GRACE;
const MAXIMUM_MANIFEST_BYTES: u64 = 16 * 1024 * 1024;
#[cfg(any(not(target_os = "linux"), test))]
const STAGING_SOCKET_ALIAS_PREFIX: &str = ".szc-";
// The size of `sockaddr_un.sun_path` on Apple targets and the BSDs. `std` refuses,
// before any system call, a socket path whose byte length is this size or more.
#[cfg(not(target_os = "linux"))]
const SOCKET_ADDRESS_PATH_CAPACITY: usize = 104;

// Unix socket addresses have a much smaller limit than filesystem paths. Linux can
// address the private staging directory through /proc/self/fd while bind/connect
// runs, so a long TMPDIR does not consume the socket pathname budget. macOS does not
// support traversing a directory through /dev/fd: it uses the direct path when that
// fits and otherwise a short alias under /tmp for the one call.
fn with_staging_socket<T>(
    root: &Path,
    name: &str,
    operation: impl FnOnce(&Path) -> io::Result<T>,
) -> io::Result<T> {
    #[cfg(target_os = "linux")]
    {
        let directory = File::open(root)?;
        let socket = PathBuf::from(format!("/proc/self/fd/{}/{name}", directory.as_raw_fd()));
        operation(&socket)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let direct = root.join(name);
        if direct.as_os_str().len() < SOCKET_ADDRESS_PATH_CAPACITY {
            return operation(&direct);
        }
        with_staging_socket_alias(Path::new(SOCKET_ALIAS_ROOT), root, name, operation)
    }
}

// Binds or connects `<alias>/e/<name>`, where `<alias>` is a fresh private
// directory under `alias_root` holding the one link `e` to `root`. The alias
// exists only for this one operation.
#[cfg(any(not(target_os = "linux"), test))]
fn with_staging_socket_alias<T>(
    alias_root: &Path,
    root: &Path,
    name: &str,
    operation: impl FnOnce(&Path) -> io::Result<T>,
) -> io::Result<T> {
    let directory = create_socket_alias_retry(root, || {
        random_socket_alias_directory(alias_root, STAGING_SOCKET_ALIAS_PREFIX)
    })?;
    let alias = directory.join(SOCKET_ALIAS_NAME);
    let result = operation(&alias.join(name));
    // The socket file lives in `root`, not in the alias, so a failure to remove the
    // alias never changes the operation's result.
    let _ = remove_socket_alias(&directory, &alias);
    result
}

fn create_guard_staging() -> io::Result<tempfile::TempDir> {
    tempfile::Builder::new()
        .prefix(TEMPORARY_DIRECTORY_PREFIX)
        .tempdir_in(std::env::temp_dir())
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct LaunchManifest {
    program: Vec<u8>,
    arguments: Vec<Vec<u8>>,
    streaming_standard_input: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    children_lock_path: Option<Vec<u8>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    step_view: Option<StepView>,
}

impl LaunchManifest {
    fn new(
        program: &Path,
        arguments: &[OsString],
        streaming_standard_input: bool,
        children_lock_path: Option<&Path>,
        step_view: Option<&StepView>,
    ) -> Self {
        Self {
            program: program.as_os_str().as_bytes().to_vec(),
            arguments: arguments
                .iter()
                .map(|argument| argument.as_bytes().to_vec())
                .collect(),
            streaming_standard_input,
            children_lock_path: children_lock_path.map(|path| path.as_os_str().as_bytes().to_vec()),
            step_view: step_view.cloned(),
        }
    }

    fn program(&self) -> OsString {
        OsString::from_vec(self.program.clone())
    }

    fn arguments(&self) -> impl Iterator<Item = OsString> + '_ {
        self.arguments.iter().cloned().map(OsString::from_vec)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ReadyIdentity {
    process_group_id: i32,
    leader_start_identity: String,
}

struct ActivityLease {
    file: File,
}

impl Drop for ActivityLease {
    fn drop(&mut self) {
        // A concurrently forked process can briefly inherit this open file
        // description before exec closes it. Unlock explicitly so such a
        // descriptor cannot extend the owner's lease after this guard drops.
        let _ = fs4::FileExt::unlock(&self.file);
    }
}

pub(crate) type ChildGuardCancellation = CancellationFlag;

pub struct StoppedChildGuard {
    child: Child,
    identity: AuthenticatedProcessGroup,
    owner_control: Option<File>,
    staging: tempfile::TempDir,
    _activity_lease: ActivityLease,
}

impl StoppedChildGuard {
    pub(crate) fn spawn_cancellable(
        program: &Path,
        arguments: &[OsString],
        environment: &[(OsString, OsString)],
        step_view: Option<&StepView>,
        children_lock_path: Option<&Path>,
        cancellation: &ChildGuardCancellation,
        configure: impl FnOnce(&mut std::process::Command) -> io::Result<()>,
    ) -> io::Result<Self> {
        let manifest =
            LaunchManifest::new(program, arguments, false, children_lock_path, step_view);
        let (child, _standard_input) =
            Self::spawn_inner(manifest, environment, cancellation, configure)?;
        Ok(child)
    }

    pub(crate) fn spawn_with_stdin_cancellable(
        program: &Path,
        arguments: &[OsString],
        environment: &[(OsString, OsString)],
        step_view: Option<&StepView>,
        children_lock_path: Option<&Path>,
        cancellation: &ChildGuardCancellation,
        configure: impl FnOnce(&mut std::process::Command) -> io::Result<()>,
    ) -> io::Result<(Self, tokio::net::UnixStream)> {
        let manifest = LaunchManifest::new(program, arguments, true, children_lock_path, step_view);
        let (mut child, standard_input) =
            Self::spawn_inner(manifest, environment, cancellation, configure)?;
        match standard_input {
            Some(standard_input) => Ok((child, standard_input)),
            None => {
                let cleanup = child.force_stop_blocking();
                Err(io::Error::other(format!(
                    "guarded child standard input unavailable; cleanup={cleanup:?}"
                )))
            }
        }
    }

    fn spawn_inner(
        manifest: LaunchManifest,
        environment: &[(OsString, OsString)],
        cancellation: &ChildGuardCancellation,
        configure: impl FnOnce(&mut std::process::Command) -> io::Result<()>,
    ) -> io::Result<(Self, Option<tokio::net::UnixStream>)> {
        if !cfg!(any(target_os = "linux", target_vendor = "apple")) {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "authenticated child process guards are unavailable",
            ));
        }
        let staging = create_guard_staging()?;
        let activity_lease = create_activity_lease(staging.path())?;
        let standard_input_listener = manifest
            .streaming_standard_input
            .then(|| {
                with_staging_socket(staging.path(), STANDARD_INPUT_SOCKET, |socket| {
                    UnixListener::bind(socket)
                })
            })
            .transpose()?;
        let manifest_bytes = serde_json::to_vec(&manifest).map_err(io::Error::other)?;
        fs::write(staging.path().join(MANIFEST_FILE), manifest_bytes)?;

        let executable = child_guard_worker_executable()?;
        let mut command = Command::new(executable);
        command.env_clear();
        if manifest.step_view.is_none() {
            command.envs(environment.iter().cloned());
        }
        #[cfg(target_os = "linux")]
        if manifest.step_view.is_some() {
            encode_step_environment(
                command.as_std_mut(),
                environment.iter().map(|(name, value)| (name, value)),
            );
        }
        command
            .env(INTERNAL_WORKER_ENVIRONMENT, GUARD_WORKER)
            .env(INTERNAL_ROOT_ENVIRONMENT, staging.path())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        start_in_new_session(command.as_std_mut());
        configure(command.as_std_mut())?;
        let mut child = command.spawn()?;
        let owner_control = match child.stdin.take() {
            Some(control) => match control.into_owned_fd().map(File::from) {
                Ok(control) => control,
                Err(failure) => {
                    let cleanup = terminate_unready_guard(&mut child);
                    return Err(io::Error::new(
                        failure.kind(),
                        format!("{failure}; cleanup={cleanup:?}"),
                    ));
                }
            },
            None => {
                let cleanup = terminate_unready_guard(&mut child);
                return Err(io::Error::other(format!(
                    "guard control pipe unavailable; cleanup={cleanup:?}"
                )));
            }
        };

        let ready = match wait_for_json::<ReadyIdentity>(
            &mut child,
            &staging.path().join(READY_FILE),
            cancellation,
        ) {
            Ok(ready) => ready,
            Err(failure) => {
                let worker = fs::read_to_string(staging.path().join(WORKER_FAILURE_FILE))
                    .unwrap_or_else(|_| "unknown".to_owned());
                drop(owner_control);
                let cleanup = terminate_unready_guard(&mut child);
                return Err(io::Error::new(
                    failure.kind(),
                    format!("{failure}; worker={worker}; cleanup={cleanup:?}"),
                ));
            }
        };
        let process_group = match Pid::from_raw(ready.process_group_id) {
            Some(process_group) => process_group,
            None => {
                drop(owner_control);
                let cleanup = terminate_unready_guard(&mut child);
                return Err(io::Error::other(format!(
                    "invalid guarded process group; cleanup={cleanup:?}"
                )));
            }
        };
        let identity =
            match AuthenticatedProcessGroup::new(process_group, ready.leader_start_identity) {
                Some(identity) => identity,
                None => {
                    drop(owner_control);
                    let cleanup = terminate_unready_guard(&mut child);
                    return Err(io::Error::other(format!(
                        "invalid guarded process identity; cleanup={cleanup:?}"
                    )));
                }
            };
        let mut guard = Self {
            child,
            identity,
            owner_control: Some(owner_control),
            staging,
            _activity_lease: activity_lease,
        };
        if !matches!(
            system_process_identity_observation(&guard.identity),
            ProcessIdentityObservation::Exact {
                leader: LeaderState::Stopped
            }
        ) {
            let cleanup = guard.force_stop_blocking();
            return Err(io::Error::other(format!(
                "guarded process did not remain stopped; cleanup={cleanup:?}"
            )));
        }
        let standard_input = match standard_input_listener
            .map(|listener| {
                let (standard_input, _) = listener.accept()?;
                standard_input.set_nonblocking(true)?;
                tokio::net::UnixStream::from_std(standard_input)
            })
            .transpose()
        {
            Ok(standard_input) => standard_input,
            Err(failure) => {
                let cleanup = guard.force_stop_blocking();
                return Err(io::Error::new(
                    failure.kind(),
                    format!("{failure}; cleanup={cleanup:?}"),
                ));
            }
        };

        Ok((guard, standard_input))
    }

    pub(crate) fn identity(&self) -> &AuthenticatedProcessGroup {
        &self.identity
    }

    /// Starts a runner-supervised command with its own process-group guard.
    /// Call on a blocking thread with an entered Tokio runtime.
    pub fn spawn_released_command(
        program: &Path,
        arguments: &[OsString],
        environment: &[(OsString, OsString)],
        children_lock_path: &Path,
        stdout: Stdio,
    ) -> io::Result<Self> {
        let cancellation = ChildGuardCancellation::default();
        let mut child = Self::spawn_cancellable(
            program,
            arguments,
            environment,
            None,
            Some(children_lock_path),
            &cancellation,
            |command| {
                command.stdout(stdout);
                Ok(())
            },
        )?;
        if let Err(error) = child.continue_execution_cancellable(&cancellation) {
            let _ = child.force_stop_blocking();
            return Err(error);
        }
        Ok(child)
    }

    pub(crate) fn continue_execution_cancellable(
        &mut self,
        cancellation: &ChildGuardCancellation,
    ) -> io::Result<()> {
        let control = self
            .owner_control
            .as_mut()
            .ok_or_else(|| io::Error::other("guard owner control unavailable"))?;
        control.write_all(&[CONTINUE])?;
        control.flush()?;
        match wait_for_file(
            &mut self.child,
            &self.staging.path().join(RELEASED_FILE),
            cancellation,
        ) {
            Ok(()) => Ok(()),
            Err(failure) => {
                match fs::read_to_string(self.staging.path().join(EXEC_FAILURE_FILE))
                    .ok()
                    .and_then(|value| value.parse::<i32>().ok())
                {
                    Some(raw_error) if raw_error > 0 => {
                        Err(io::Error::from_raw_os_error(raw_error))
                    }
                    _ => Err(failure),
                }
            }
        }
    }

    pub fn take_stdout(&mut self) -> Option<ChildStdout> {
        self.child.stdout.take()
    }

    pub fn take_stderr(&mut self) -> Option<ChildStderr> {
        self.child.stderr.take()
    }

    pub async fn wait(&mut self) -> io::Result<ExitStatus> {
        let guard_status = self.child.wait().await?;
        if !guard_status.success() {
            return Err(io::Error::other("child process guard failed"));
        }
        require_quiesced_marker(self.staging.path())?;
        let raw_status = fs::read_to_string(self.staging.path().join(STATUS_FILE))?
            .parse::<i32>()
            .map_err(|_| io::Error::other("guarded child status is invalid"))?;
        Ok(ExitStatus::from_raw(raw_status))
    }

    pub(crate) async fn force_stop(&mut self) -> io::Result<()> {
        let termination = self.request_stop();
        let _ = self.child.wait().await;
        self.finish_forced_stop(termination)
    }

    pub(crate) fn force_stop_blocking(&mut self) -> io::Result<()> {
        let termination = self.request_stop();
        wait_for_guard_exit(&mut self.child, WORKER_BOUNDARY_TIMEOUT)?;
        self.finish_forced_stop(termination)
    }

    fn request_stop(&mut self) -> AuthenticatedSignalResult {
        let termination = terminate_authenticated_process_group(&self.identity);
        if let Some(mut control) = self.owner_control.take() {
            let _ = control.write_all(&[TERMINATE]);
            let _ = control.flush();
        }
        termination
    }

    /// Signals the guarded group and leaves the worker to collect its exit status.
    pub fn kill_group(&self) {
        let _ = terminate_authenticated_process_group(&self.identity);
    }

    fn finish_forced_stop(&self, termination: AuthenticatedSignalResult) -> io::Result<()> {
        if require_quiesced_marker(self.staging.path()).is_ok() {
            return Ok(());
        }
        cleanup_adopted_group(&self.identity, termination)?;
        write_atomic(&self.staging.path().join(QUIESCED_FILE), b"quiesced\n")
            .map_err(|()| io::Error::other("failed to record guarded group cleanup"))
    }
}

impl Drop for StoppedChildGuard {
    fn drop(&mut self) {
        // EOF is the owner-loss signal. The independent guard remains alive long
        // enough to terminate the stopped or released process group and wait for it to exit.
        self.owner_control.take();
    }
}

fn child_guard_worker_executable() -> io::Result<PathBuf> {
    crate::process::internal_worker_executable()
}

/// The child-guard and result-validation worker this test build resolves as if
/// `USEFUL_TEST_INTERNAL_WORKER_EXECUTABLE` were unset, without launching it.
#[cfg(feature = "test-fixtures")]
pub fn unsupplied_internal_worker_executable() -> io::Result<PathBuf> {
    crate::process::unsupplied_internal_worker_executable()
}

fn create_activity_lease(root: &Path) -> io::Result<ActivityLease> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(root.join(ACTIVITY_LOCK_FILE))?;
    fs4::FileExt::lock_shared(&file)?;
    Ok(ActivityLease { file })
}

pub(crate) async fn force_stop_direct_child(child: &mut Child) -> Result<(), ()> {
    let _ = child.start_kill();
    child.wait().await.map(|_| ()).map_err(|_| ())
}

fn terminate_unready_guard(child: &mut Child) -> io::Result<()> {
    // The control pipe is closed. Give the guard time to reap its leader on EOF.
    if wait_for_guard_exit(child, UNREADY_GUARD_GRACE).is_ok() {
        return Ok(());
    }
    if let Some(process_group) = child
        .id()
        .and_then(|process_id| i32::try_from(process_id).ok())
        .and_then(Pid::from_raw)
    {
        let _ = kill_process_group(process_group, Signal::KILL);
    }
    let _ = child.start_kill();
    wait_for_guard_exit(child, WORKER_BOUNDARY_TIMEOUT)
}

fn wait_for_guard_exit(child: &mut Child, timeout: Duration) -> io::Result<()> {
    let started = useful_support::monotonic_now();
    loop {
        if child.try_wait()?.is_some() {
            return Ok(());
        }
        if useful_support::elapsed(started) >= timeout {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "child process guard did not exit",
            ));
        }
        useful_support::sleep(WORKER_POLL_INTERVAL);
    }
}

fn wait_for_json<Document>(
    child: &mut Child,
    path: &Path,
    cancellation: &ChildGuardCancellation,
) -> io::Result<Document>
where
    Document: for<'de> Deserialize<'de>,
{
    wait_for_boundary(child, path, cancellation, |path| match fs::read(path) {
        Ok(bytes) => serde_json::from_slice(&bytes)
            .map(Some)
            .map_err(io::Error::other),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    })
}

fn wait_for_file(
    child: &mut Child,
    path: &Path,
    cancellation: &ChildGuardCancellation,
) -> io::Result<()> {
    wait_for_boundary(child, path, cancellation, |path| match fs::metadata(path) {
        Ok(metadata) if metadata.is_file() => Ok(Some(())),
        Ok(_) => Err(io::Error::other("guard boundary is not a file")),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    })
}

fn wait_for_boundary<Output>(
    child: &mut Child,
    path: &Path,
    cancellation: &ChildGuardCancellation,
    mut inspect: impl FnMut(&Path) -> io::Result<Option<Output>>,
) -> io::Result<Output> {
    let started = useful_support::monotonic_now();
    loop {
        if let Some(output) = inspect(path)? {
            return Ok(output);
        }
        if cancellation.is_cancelled() {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "child process guard launch cancelled",
            ));
        }
        if child.try_wait()?.is_some() {
            return inspect(path)?
                .ok_or_else(|| io::Error::other("child process guard exited early"));
        }
        if worker_boundary_timed_out(useful_support::elapsed(started)) {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "child process guard did not respond",
            ));
        }
        useful_support::sleep(WORKER_POLL_INTERVAL);
    }
}

fn worker_boundary_timed_out(elapsed: Duration) -> bool {
    elapsed >= WORKER_BOUNDARY_TIMEOUT
}

/// Whether this process was launched in a child-guard worker role. Asking also records that
/// the executable dispatches the worker roles, which lets a test build of it be its own
/// worker: an executable's `main` asks, a test never does.
pub fn internal_worker_requested() -> bool {
    crate::process::record_internal_worker_dispatch();
    matches!(
        std::env::var(INTERNAL_WORKER_ENVIRONMENT).as_deref(),
        Ok(GUARD_WORKER | LEADER_WORKER)
    )
}

pub fn run_internal_worker() -> ExecutionOutcome {
    let mode = std::env::var(INTERNAL_WORKER_ENVIRONMENT);
    let result = match mode.as_deref() {
        Ok(GUARD_WORKER) => run_guard_worker(),
        Ok(LEADER_WORKER) => run_leader_worker(),
        _ => Err(()),
    };
    if result.is_ok() {
        ExecutionOutcome::Succeeded
    } else {
        if let (Ok(mode), Ok(root)) = (mode, internal_root()) {
            let _ = write_atomic(&root.join(WORKER_FAILURE_FILE), mode.as_bytes());
        }
        ExecutionOutcome::Failed
    }
}

fn hold_children_lock(manifest: &LaunchManifest) -> Result<Option<File>, ()> {
    use rustix::fs::{Mode, OFlags, open};

    manifest
        .children_lock_path
        .as_deref()
        .map(|path| {
            let path = Path::new(OsStr::from_bytes(path));
            if !path.is_absolute() {
                return Err(());
            }
            let file = open(
                path,
                OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map(File::from)
            .map_err(|_| ())?;
            if !file.metadata().map_err(|_| ())?.is_file() {
                return Err(());
            }
            fs4::FileExt::lock_shared(&file).map_err(|_| ())?;
            Ok(file)
        })
        .transpose()
}

fn run_guard_worker() -> Result<(), ()> {
    let root = internal_root()?;
    let manifest = read_manifest(&root)?;
    // Own the lock in the guard, before the leader can run. CLOEXEC prevents
    // either the leader or the launched program from inheriting it.
    let children_lock = hold_children_lock(&manifest)?;
    // A runner with an unquiesced group must remain fenced even past the
    // usual cleanup deadline. A runner startup supplies its own deadline.
    let reap_timeout = children_lock.is_none().then_some(WORKER_BOUNDARY_TIMEOUT);
    let executable = crate::process::internal_worker_executable().map_err(|_| ())?;
    let exec_boundary = with_staging_socket(&root, EXEC_BOUNDARY_SOCKET, |socket| {
        UnixListener::bind(socket)
    })
    .map_err(|_| ())?;
    let mut leader = std::process::Command::new(executable);
    leader
        .env(INTERNAL_WORKER_ENVIRONMENT, LEADER_WORKER)
        .env(INTERNAL_ROOT_ENVIRONMENT, &root)
        .env(
            INTERNAL_PARENT_ENVIRONMENT,
            getpid().as_raw_pid().to_string(),
        )
        .stdin(Stdio::null())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());
    start_in_new_session(&mut leader);
    let mut leader = leader.spawn().map_err(|_| ())?;
    let ready = (|| {
        let leader_pid = i32::try_from(leader.id())
            .ok()
            .and_then(Pid::from_raw)
            .ok_or(())?;
        let (_, stopped) = waitpid(Some(leader_pid), WaitOptions::UNTRACED)
            .map_err(|_| ())?
            .ok_or(())?;
        if !stopped.stopped() {
            return Err(());
        }
        let identity = identity_for_stopped_leader(leader_pid)?;
        let (exec_boundary, _) = exec_boundary.accept().map_err(|_| ())?;
        exec_boundary
            .set_read_timeout(Some(WORKER_BOUNDARY_TIMEOUT))
            .map_err(|_| ())?;
        write_json_atomic(
            &root.join(READY_FILE),
            &ReadyIdentity {
                process_group_id: identity.process_group().as_raw_pid(),
                leader_start_identity: identity.leader_start_identity().to_owned(),
            },
        )?;
        Ok((identity, exec_boundary))
    })();
    let Ok((identity, mut exec_boundary)) = ready else {
        // A stopped leader in its own session does not receive SIGHUP when the guard exits.
        let _ = leader.kill();
        let _ = leader.wait();
        return Err(());
    };

    let inspector = SystemProcessIdentityInspector;
    let mut continuation = [0_u8; 1];
    if io::stdin().lock().read_exact(&mut continuation).is_err() {
        cleanup_owned_group(&root, &identity, &mut leader, &inspector, reap_timeout)?;
        cleanup_owner_staging(&root);
        return Err(());
    }
    if continuation != [CONTINUE]
        || !matches!(
            continue_authenticated_process_group(&identity),
            AuthenticatedSignalResult::Signalled
        )
    {
        cleanup_owned_group(&root, &identity, &mut leader, &inspector, reap_timeout)?;
        return Err(());
    }
    let mut exec_failure = Vec::new();
    if exec_boundary.read_to_end(&mut exec_failure).is_err() || !exec_failure.is_empty() {
        if !exec_failure.is_empty() {
            let _ = write_atomic(&root.join(EXEC_FAILURE_FILE), &exec_failure);
        }
        cleanup_owned_group(&root, &identity, &mut leader, &inspector, reap_timeout)?;
        return Err(());
    }
    if write_atomic(&root.join(RELEASED_FILE), b"released\n").is_err() {
        cleanup_owned_group(&root, &identity, &mut leader, &inspector, reap_timeout)?;
        return Err(());
    }

    let (owner_event, owner_events) = mpsc::channel();
    drop(std::thread::spawn(move || {
        let mut request = [0_u8; 1];
        let event = if io::stdin().read_exact(&mut request).is_ok() && request == [TERMINATE] {
            OwnerEvent::TerminationRequested
        } else {
            OwnerEvent::Lost
        };
        let _ = owner_event.send(event);
    }));

    monitor_guarded_child(
        &root,
        &identity,
        &mut leader,
        &owner_events,
        &inspector,
        reap_timeout,
    )
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum OwnerEvent {
    TerminationRequested,
    Lost,
}

fn monitor_guarded_child(
    root: &Path,
    identity: &AuthenticatedProcessGroup,
    leader: &mut std::process::Child,
    owner_events: &mpsc::Receiver<OwnerEvent>,
    inspector: &impl ProcessIdentityInspector,
    reap_timeout: Option<Duration>,
) -> Result<(), ()> {
    loop {
        if let Ok(owner_event) = owner_events.try_recv() {
            cleanup_owned_group(root, identity, leader, inspector, reap_timeout)?;
            if owner_event == OwnerEvent::Lost {
                cleanup_owner_staging(root);
            }
            return Err(());
        }
        let observation = match observe_owned_leader(identity, inspector) {
            Ok(observation) => observation,
            Err(Errno::INTR) => continue,
            Err(_) => ProcessIdentityObservation::Unavailable,
        };
        match observation {
            ProcessIdentityObservation::Exact {
                leader: LeaderState::Zombie,
            } => {
                let status = cleanup_owned_group(root, identity, leader, inspector, reap_timeout)?;
                write_atomic(
                    &root.join(STATUS_FILE),
                    status.into_raw().to_string().as_bytes(),
                )?;
                return Ok(());
            }
            ProcessIdentityObservation::Exact { .. } => {}
            ProcessIdentityObservation::Absent | ProcessIdentityObservation::Unavailable => {
                cleanup_owned_group(root, identity, leader, inspector, reap_timeout)?;
                return Err(());
            }
        }
        useful_support::sleep(WORKER_POLL_INTERVAL);
    }
}

#[cfg(not(target_vendor = "apple"))]
fn observe_owned_leader(
    identity: &AuthenticatedProcessGroup,
    inspector: &impl ProcessIdentityInspector,
) -> Result<ProcessIdentityObservation, Errno> {
    observe_owned_leader_with(identity, inspector, || {
        match waitid(
            WaitId::Pid(identity.process_group()),
            WaitIdOptions::EXITED | WaitIdOptions::NOHANG | WaitIdOptions::NOWAIT,
        ) {
            Ok(Some(_)) => Ok(true),
            Ok(None) | Err(Errno::CHILD) => Ok(false),
            Err(error) => Err(error),
        }
    })
}

#[cfg(target_vendor = "apple")]
fn observe_owned_leader(
    identity: &AuthenticatedProcessGroup,
    _inspector: &impl ProcessIdentityInspector,
) -> Result<ProcessIdentityObservation, Errno> {
    match waitid(
        WaitId::Pid(identity.process_group()),
        WaitIdOptions::EXITED | WaitIdOptions::NOHANG | WaitIdOptions::NOWAIT,
    ) {
        Ok(Some(_)) => Ok(ProcessIdentityObservation::Exact {
            leader: LeaderState::Zombie,
        }),
        // The authenticated guard is the direct parent and never reaps the leader
        // outside cleanup. That relationship pins the identity while Darwin's
        // libproc view may be transiently unavailable around process exit.
        Ok(None) => Ok(ProcessIdentityObservation::Exact {
            leader: LeaderState::Running,
        }),
        Err(error) => Err(error),
    }
}

#[cfg(any(not(target_vendor = "apple"), test))]
fn observe_owned_leader_with(
    identity: &AuthenticatedProcessGroup,
    inspector: &impl ProcessIdentityInspector,
    mut exited_without_reaping: impl FnMut() -> Result<bool, Errno>,
) -> Result<ProcessIdentityObservation, Errno> {
    if exited_without_reaping()? {
        return Ok(ProcessIdentityObservation::Exact {
            leader: LeaderState::Zombie,
        });
    }
    let observation = inspector.observe(identity);
    if matches!(
        observation,
        ProcessIdentityObservation::Absent | ProcessIdentityObservation::Unavailable
    ) && exited_without_reaping()?
    {
        // Darwin's libproc stops exposing a leader as it becomes a zombie. The
        // second non-reaping child observation closes that transition race.
        return Ok(ProcessIdentityObservation::Exact {
            leader: LeaderState::Zombie,
        });
    }
    Ok(observation)
}

fn run_leader_worker() -> Result<(), ()> {
    let root = internal_root()?;
    let manifest = read_manifest(&root)?;
    let expected_parent = std::env::var(INTERNAL_PARENT_ENVIRONMENT)
        .ok()
        .and_then(|value| value.parse::<i32>().ok())
        .and_then(Pid::from_raw)
        .ok_or(())?;
    if getppid() != Some(expected_parent) {
        return Err(());
    }
    let exec_boundary = with_staging_socket(&root, EXEC_BOUNDARY_SOCKET, |socket| {
        UnixStream::connect(socket)
    })
    .map_err(|_| ())?;
    let standard_input = manifest
        .streaming_standard_input
        .then(|| {
            with_staging_socket(&root, STANDARD_INPUT_SOCKET, |socket| {
                UnixStream::connect(socket)
            })
        })
        .transpose()
        .map_err(|_| ())?;
    if getppid() != Some(expected_parent)
        || getpid() != rustix::process::getpgrp()
        || kill_process(getpid(), Signal::STOP).is_err()
    {
        return Err(());
    }
    if getppid() != Some(expected_parent) {
        return Err(());
    }

    let mut command = std::process::Command::new(manifest.program());
    #[cfg(target_os = "linux")]
    if manifest.step_view.is_some() {
        command.env_clear().envs(decode_step_environment());
    }
    command
        .args(manifest.arguments())
        .env_remove(INTERNAL_WORKER_ENVIRONMENT)
        .env_remove(INTERNAL_ROOT_ENVIRONMENT)
        .env_remove(INTERNAL_PARENT_ENVIRONMENT);
    let standard_input = standard_input.map_or_else(Stdio::null, |standard_input| {
        Stdio::from(OwnedFd::from(standard_input))
    });
    let mut exec_boundary = Some(exec_boundary);
    let errno = if let Some(view) = &manifest.step_view {
        match view.launch(&command, standard_input, || drop(exec_boundary.take())) {
            Ok(impossible) => match impossible {},
            Err(error) => error.raw_os_error(),
        }
    } else {
        command.stdin(standard_input).exec().raw_os_error()
    };
    let mut exec_boundary = exec_boundary.ok_or(())?;
    let raw_error = errno.unwrap_or(-1).to_string();
    exec_boundary
        .write_all(raw_error.as_bytes())
        .and_then(|()| exec_boundary.flush())
        .map_err(|_| ())?;
    Err(())
}

fn identity_for_stopped_leader(leader: Pid) -> Result<AuthenticatedProcessGroup, ()> {
    let identity = capture_process_group_identity(leader).ok_or(())?;
    if matches!(
        system_process_identity_observation(&identity),
        ProcessIdentityObservation::Exact {
            leader: LeaderState::Stopped
        }
    ) {
        Ok(identity)
    } else {
        Err(())
    }
}

fn cleanup_owned_group(
    root: &Path,
    identity: &AuthenticatedProcessGroup,
    leader: &mut std::process::Child,
    inspector: &impl ProcessIdentityInspector,
    reap_timeout: Option<Duration>,
) -> Result<ExitStatus, ()> {
    terminate_owned_group(identity, inspector)?;
    let status = leader.wait().map_err(|_| ())?;
    reap_owned_process_group(identity.process_group(), reap_timeout).map_err(|_| ())?;
    write_atomic(&root.join(QUIESCED_FILE), b"quiesced\n")?;
    Ok(status)
}

fn terminate_owned_group(
    identity: &AuthenticatedProcessGroup,
    inspector: &impl ProcessIdentityInspector,
) -> Result<(), ()> {
    if matches!(
        terminate_authenticated_process_group_with(identity, inspector),
        AuthenticatedSignalResult::Signalled
    ) {
        return Ok(());
    }

    // The guard created this leader, observed its authenticated stopped state,
    // and has deliberately not reaped it. That kernel parent/child relationship
    // pins the PID and authenticates this fallback even when inspection is lost.
    match kill_process_group(identity.process_group(), Signal::KILL) {
        Ok(()) | Err(Errno::SRCH) => Ok(()),
        // Darwin reports EPERM when the retained group contains only the
        // unreaped zombie leader. Reaping that owned child removes the group.
        Err(Errno::PERM) if cfg!(target_vendor = "apple") => Ok(()),
        Err(_) => Err(()),
    }
}

#[cfg(any(target_os = "linux", target_vendor = "apple"))]
fn cleanup_adopted_group(
    identity: &AuthenticatedProcessGroup,
    termination: AuthenticatedSignalResult,
) -> io::Result<()> {
    match termination {
        AuthenticatedSignalResult::Signalled => {
            reap_owned_process_group(identity.process_group(), Some(WORKER_BOUNDARY_TIMEOUT))
        }
        AuthenticatedSignalResult::Absent
            if process_group_is_quiescent(identity.process_group()) =>
        {
            Ok(())
        }
        AuthenticatedSignalResult::Absent | AuthenticatedSignalResult::Unavailable => Err(
            io::Error::other("guarded process group ownership is unavailable"),
        ),
    }
}

#[cfg(not(any(target_os = "linux", target_vendor = "apple")))]
fn cleanup_adopted_group(
    _identity: &AuthenticatedProcessGroup,
    _termination: AuthenticatedSignalResult,
) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "authenticated child process guards are unavailable",
    ))
}

#[cfg(any(target_os = "linux", target_vendor = "apple"))]
fn reap_owned_process_group(process_group: Pid, timeout: Option<Duration>) -> io::Result<()> {
    let started = useful_support::monotonic_now();
    while !process_group_is_quiescent(process_group) {
        if timeout.is_some_and(|timeout| useful_support::elapsed(started) >= timeout) {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "guarded process group did not exit",
            ));
        }
        useful_support::sleep(WORKER_POLL_INTERVAL);
    }
    Ok(())
}

#[cfg(not(any(target_os = "linux", target_vendor = "apple")))]
fn reap_owned_process_group(_process_group: Pid, _timeout: Option<Duration>) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "authenticated child process guards are unavailable",
    ))
}

fn require_quiesced_marker(root: &Path) -> io::Result<()> {
    match fs::metadata(root.join(QUIESCED_FILE)) {
        Ok(metadata) if metadata.is_file() => Ok(()),
        Ok(_) => Err(io::Error::other("guard cleanup marker is not a file")),
        Err(error) => Err(error),
    }
}

fn cleanup_owner_staging(root: &Path) {
    let _ = fs::remove_dir_all(root);
}

fn internal_root() -> Result<PathBuf, ()> {
    std::env::var_os(INTERNAL_ROOT_ENVIRONMENT)
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .ok_or(())
}

fn read_manifest(root: &Path) -> Result<LaunchManifest, ()> {
    let file = File::open(root.join(MANIFEST_FILE)).map_err(|_| ())?;
    let metadata = file.metadata().map_err(|_| ())?;
    if !metadata.is_file() || metadata.len() > MAXIMUM_MANIFEST_BYTES {
        return Err(());
    }
    let mut bytes = Vec::new();
    file.take(MAXIMUM_MANIFEST_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| ())?;
    if u64::try_from(bytes.len())
        .ok()
        .is_none_or(|size| size > MAXIMUM_MANIFEST_BYTES)
    {
        return Err(());
    }
    serde_json::from_slice(&bytes).map_err(|_| ())
}

fn write_json_atomic(path: &Path, document: &impl Serialize) -> Result<(), ()> {
    let bytes = serde_json::to_vec(document).map_err(|_| ())?;
    write_atomic(path, &bytes)
}

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), ()> {
    let temporary = path.with_extension("tmp");
    let mut file = File::create(&temporary).map_err(|_| ())?;
    file.write_all(bytes).map_err(|_| ())?;
    file.flush().map_err(|_| ())?;
    fs::rename(temporary, path).map_err(|_| ())
}

#[cfg(test)]
mod tests {
    use std::process::Command as StdCommand;

    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use useful_test_support::watchdog::{FIXTURE_WAIT_BASE, host_scaled_timeout};

    #[cfg(target_os = "linux")]
    use super::super::process_group::capture_process_group_identity;
    use super::*;

    const STALLED_BOUNDARY_FIXTURE: &str =
        "workflow::child_guard::tests::stalled_ready_boundary_fixture";
    #[cfg(target_os = "linux")]
    const NESTED_OWNER_FIXTURE: &str =
        "workflow::child_guard::tests::nested_process_group_owner_fixture";
    #[cfg(target_os = "linux")]
    const NESTED_LEADER_FIXTURE: &str =
        "workflow::child_guard::tests::nested_process_group_leader_fixture";
    #[cfg(target_os = "linux")]
    const NESTED_DESCENDANT_FIXTURE: &str =
        "workflow::child_guard::tests::nested_stubborn_descendant_fixture";
    #[cfg(target_os = "linux")]
    const UNRELATED_SIBLING_FIXTURE: &str =
        "workflow::child_guard::tests::unrelated_sibling_fixture";
    #[cfg(target_os = "linux")]
    const NESTED_FIXTURE_ROOT: &str = "USEFUL_NESTED_GUARD_FIXTURE_ROOT";

    struct UnavailableInspector;

    impl ProcessIdentityInspector for UnavailableInspector {
        fn observe(&self, _identity: &AuthenticatedProcessGroup) -> ProcessIdentityObservation {
            ProcessIdentityObservation::Unavailable
        }
    }

    const LONG_TMPDIR_FIXTURE: &str =
        "workflow::child_guard::tests::guarded_child_long_tmpdir_fixture";
    const LONG_TMPDIR_FIXTURE_ROOT: &str = "USEFUL_LONG_TMPDIR_FIXTURE_ROOT";

    fn long_directory_under(parent: &Path) -> PathBuf {
        let root = parent.join("long-directory-component-".repeat(5));
        fs::create_dir(&root).unwrap();
        assert!(root.join(TEMPORARY_DIRECTORY_PREFIX).as_os_str().len() > 108);
        root
    }

    #[tokio::test]
    #[ignore = "run only in a child process with a long TMPDIR"]
    async fn guarded_child_long_tmpdir_fixture() {
        let root = PathBuf::from(std::env::var_os(LONG_TMPDIR_FIXTURE_ROOT).unwrap());
        let arguments = [
            OsString::from("-c"),
            OsString::from("IFS= read -r line; printf 'received:%s\\n' \"$line\""),
        ];
        let cancellation = ChildGuardCancellation::default();
        let (mut child, mut standard_input) = StoppedChildGuard::spawn_with_stdin_cancellable(
            Path::new("/bin/sh"),
            &arguments,
            &[],
            None,
            None,
            &cancellation,
            |_| Ok(()),
        )
        .unwrap();
        assert!(child.staging.path().starts_with(&root));
        assert!(child.staging.path().join(EXEC_BOUNDARY_SOCKET).exists());
        assert!(child.staging.path().join(STANDARD_INPUT_SOCKET).exists());
        let mut standard_output = child.take_stdout().unwrap();
        child.continue_execution_cancellable(&cancellation).unwrap();

        standard_input.write_all(b"long tmpdir\n").await.unwrap();
        standard_input.shutdown().await.unwrap();
        let mut output = Vec::new();
        standard_output.read_to_end(&mut output).await.unwrap();

        assert!(child.wait().await.unwrap().success());
        assert_eq!(output, b"received:long tmpdir\n");
    }

    #[test]
    fn guarded_child_starts_under_a_long_tmpdir() {
        let temporary = tempfile::tempdir_in("/tmp").unwrap();
        let root = long_directory_under(temporary.path());
        let status = StdCommand::new(std::env::current_exe().unwrap())
            .args(["--exact", LONG_TMPDIR_FIXTURE, "--ignored"])
            .env("TMPDIR", &root)
            .env(LONG_TMPDIR_FIXTURE_ROOT, &root)
            .status()
            .unwrap();
        assert!(status.success());
    }

    #[test]
    fn a_socket_alias_lasts_only_for_its_operation() {
        use std::os::unix::fs::FileTypeExt as _;

        let alias_root = tempfile::tempdir_in("/tmp").unwrap();
        let temporary = tempfile::tempdir_in("/tmp").unwrap();
        let root = long_directory_under(temporary.path());
        let alias_root_is_empty = || fs::read_dir(alias_root.path()).unwrap().next().is_none();

        let _listener =
            with_staging_socket_alias(alias_root.path(), &root, EXEC_BOUNDARY_SOCKET, |socket| {
                assert!(socket.starts_with(alias_root.path()));
                UnixListener::bind(socket)
            })
            .unwrap();
        let socket = fs::symlink_metadata(root.join(EXEC_BOUNDARY_SOCKET)).unwrap();
        assert!(socket.file_type().is_socket());
        assert!(alias_root_is_empty());

        let failure =
            with_staging_socket_alias(alias_root.path(), &root, STANDARD_INPUT_SOCKET, |socket| {
                UnixStream::connect(socket)
            })
            .unwrap_err();
        assert_eq!(failure.kind(), io::ErrorKind::NotFound);
        assert!(alias_root_is_empty());
    }

    #[test]
    fn worker_boundary_allows_waits_beyond_ten_seconds() {
        assert!(!worker_boundary_timed_out(Duration::from_secs(11)));
        assert!(worker_boundary_timed_out(MAXIMUM_CANCELLATION_GRACE));
    }

    #[test]
    #[ignore = "launched only as the stalled child-guard boundary fixture"]
    fn stalled_ready_boundary_fixture() {
        let mut byte = [0_u8; 1];
        let _ = std::io::stdin().read_exact(&mut byte);
    }

    #[tokio::test]
    async fn stalled_ready_boundary_observes_cancellation() {
        let temporary = tempfile::tempdir().unwrap();
        let ready = temporary.path().join(READY_FILE);
        let cancellation = ChildGuardCancellation::default();
        let blocking_cancellation = cancellation.clone();
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", STALLED_BOUNDARY_FIXTURE, "--ignored"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let (entered, entry) = tokio::sync::oneshot::channel();
        let boundary = tokio::task::spawn_blocking(move || {
            let mut entered = Some(entered);
            let result = wait_for_boundary(&mut child, &ready, &blocking_cancellation, |_| {
                if let Some(entered) = entered.take() {
                    let _ = entered.send(());
                }
                Ok::<_, io::Error>(None::<()>)
            });
            (child, result)
        });

        entry.await.unwrap();
        cancellation.cancel();
        let (mut child, result) = boundary.await.unwrap();
        let _ = child.start_kill();
        let _ = child.wait().await;

        assert!(matches!(result, Err(error) if error.kind() == io::ErrorKind::Interrupted));
    }

    #[tokio::test]
    async fn a_boundary_written_before_the_guard_exits_is_read_after_its_exit() {
        let temporary = tempfile::tempdir().unwrap();
        let path = temporary.path().join(RELEASED_FILE);
        for boundary_written in [true, false] {
            let mut child = Command::new("/bin/sh")
                .args(["-c", "exit 0"])
                .stdin(Stdio::null())
                .spawn()
                .unwrap();
            child.wait().await.unwrap();

            let mut inspections = 0;
            let result = wait_for_boundary(
                &mut child,
                &path,
                &ChildGuardCancellation::default(),
                |_| {
                    inspections += 1;
                    Ok((boundary_written && inspections == 2).then_some(()))
                },
            );
            if boundary_written {
                result.unwrap();
            } else {
                assert_eq!(result.unwrap_err().kind(), io::ErrorKind::Other);
            }
            assert_eq!(inspections, 2);
        }
    }

    #[tokio::test]
    async fn guarded_child_can_receive_streaming_standard_input() {
        let worker = child_guard_worker_executable().unwrap();
        match std::env::var_os("USEFUL_TEST_INTERNAL_WORKER_EXECUTABLE") {
            Some(supplied_worker) => assert_eq!(worker.as_os_str(), supplied_worker),
            None => assert!(
                worker.ends_with("examples/internal-worker"),
                "unsupplied worker must be the example beside the test executable: {worker:?}"
            ),
        }
        assert_ne!(worker, std::env::current_exe().unwrap());
        let arguments = [
            OsString::from("-c"),
            OsString::from("IFS= read -r line; printf 'received:%s\\n' \"$line\""),
        ];
        let cancellation = ChildGuardCancellation::default();
        let (mut child, mut standard_input) = StoppedChildGuard::spawn_with_stdin_cancellable(
            Path::new("/bin/sh"),
            &arguments,
            &[(
                OsString::from("TEST_SENTINEL"),
                OsString::from("private-sentinel"),
            )],
            None,
            None,
            &cancellation,
            |_| Ok(()),
        )
        .unwrap();
        let manifest: serde_json::Value =
            serde_json::from_slice(&fs::read(child.staging.path().join(MANIFEST_FILE)).unwrap())
                .unwrap();
        assert!(manifest.get("environment").is_none());
        assert!(
            !fs::read(child.staging.path().join(MANIFEST_FILE))
                .unwrap()
                .windows(b"private-sentinel".len())
                .any(|bytes| bytes == b"private-sentinel")
        );
        let mut standard_output = child.take_stdout().unwrap();
        child.continue_execution_cancellable(&cancellation).unwrap();

        standard_input.write_all(b"exact input\n").await.unwrap();
        standard_input.shutdown().await.unwrap();
        let mut output = Vec::new();
        standard_output.read_to_end(&mut output).await.unwrap();

        assert!(child.wait().await.unwrap().success());
        assert_eq!(output, b"received:exact input\n");
    }

    #[test]
    #[ignore = "launched only as a guarded process that waits for cleanup"]
    fn children_lock_cleanup_fixture() {
        loop {
            std::thread::park();
        }
    }

    fn stopped_cleanup_fixture(
        children_lock_path: Option<&Path>,
        cancellation: &ChildGuardCancellation,
    ) -> StoppedChildGuard {
        let arguments = [
            OsString::from("--exact"),
            OsString::from("workflow::child_guard::tests::children_lock_cleanup_fixture"),
            OsString::from("--ignored"),
        ];
        StoppedChildGuard::spawn_cancellable(
            &std::env::current_exe().unwrap(),
            &arguments,
            &[],
            None,
            children_lock_path,
            cancellation,
            |_| Ok(()),
        )
        .unwrap()
    }

    #[tokio::test]
    async fn guard_holds_children_lock_until_owner_loss_cleanup_reaps_the_group() {
        use std::os::unix::fs::OpenOptionsExt as _;

        struct ResumeOnDrop(Pid);

        impl Drop for ResumeOnDrop {
            fn drop(&mut self) {
                let _ = kill_process(self.0, Signal::CONT);
            }
        }

        let root = tempfile::tempdir().unwrap();
        let lock_path = root.path().join("children.lock");
        let contender = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&lock_path)
            .unwrap();
        let cancellation = ChildGuardCancellation::default();
        let mut guard = stopped_cleanup_fixture(Some(&lock_path), &cancellation);
        let group = guard.identity().process_group();
        guard.continue_execution_cancellable(&cancellation).unwrap();

        fs4::FileExt::try_lock_shared(&contender).unwrap();
        fs4::FileExt::unlock(&contender).unwrap();
        assert!(matches!(
            fs4::FileExt::try_lock(&contender),
            Err(fs4::TryLockError::WouldBlock)
        ));

        // Keep the group alive across EOF until the worker can resume cleanup.
        let worker = Pid::from_raw(i32::try_from(guard.child.id().unwrap()).unwrap()).unwrap();
        kill_process(worker, Signal::STOP).unwrap();
        let resume = ResumeOnDrop(worker);
        assert!(
            waitpid(Some(worker), WaitOptions::UNTRACED)
                .unwrap()
                .unwrap()
                .1
                .stopped()
        );
        drop(guard.owner_control.take().unwrap());
        assert!(!process_group_is_quiescent(group));
        assert!(matches!(
            fs4::FileExt::try_lock(&contender),
            Err(fs4::TryLockError::WouldBlock)
        ));
        drop(resume);

        let status = host_scaled_timeout(
            "owner-loss guard exit",
            FIXTURE_WAIT_BASE,
            guard.child.wait(),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(!status.success());
        assert!(process_group_is_quiescent(group));
        fs4::FileExt::try_lock(&contender).unwrap();
    }

    #[tokio::test]
    async fn guard_reaps_the_group_when_it_cannot_record_release() {
        let cancellation = ChildGuardCancellation::default();
        let mut guard = stopped_cleanup_fixture(None, &cancellation);
        fs::create_dir(guard.staging.path().join(RELEASED_FILE)).unwrap();
        assert!(guard.continue_execution_cancellable(&cancellation).is_err());

        let status = host_scaled_timeout(
            "guard exit after release write failure",
            FIXTURE_WAIT_BASE,
            guard.child.wait(),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(!status.success());
        let group = guard.identity().process_group();
        if !process_group_is_quiescent(group) {
            let _ = terminate_authenticated_process_group(guard.identity());
            panic!("guard exited without reaping its group");
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn owner_death_before_registration_never_executes_user_code() {
        let staging = tempfile::Builder::new()
            .prefix(TEMPORARY_DIRECTORY_PREFIX)
            .tempdir_in("/tmp")
            .unwrap();
        let marker_root = tempfile::tempdir().unwrap();
        let marker = marker_root.path().join("user-code-ran");
        let manifest = LaunchManifest {
            program: b"/bin/sh".to_vec(),
            arguments: vec![
                b"-c".to_vec(),
                b"touch \"$1\"".to_vec(),
                b"sh".to_vec(),
                marker.as_os_str().as_bytes().to_vec(),
            ],
            streaming_standard_input: false,
            children_lock_path: None,
            step_view: None,
        };
        fs::write(
            staging.path().join(MANIFEST_FILE),
            serde_json::to_vec(&manifest).unwrap(),
        )
        .unwrap();

        let control = staging.path().join("owner-control");
        let guard_pid = staging.path().join("guard.pid");
        let ready_path = staging.path().join(READY_FILE);
        let mut owner = StdCommand::new("/bin/sh")
            .arg("-c")
            .arg(
                "set -eu; mkfifo \"$CONTROL\"; exec 3<>\"$CONTROL\"; \
                 \"$GUARD_BIN\" <\"$CONTROL\" 3>&- & guard=$!; \
                 printf '%s\\n' \"$guard\" > \"$GUARD_PID\"; wait \"$guard\"",
            )
            .env("CONTROL", &control)
            .env("GUARD_BIN", child_guard_worker_executable().unwrap())
            .env("GUARD_PID", &guard_pid)
            .env(INTERNAL_WORKER_ENVIRONMENT, GUARD_WORKER)
            .env(INTERNAL_ROOT_ENVIRONMENT, staging.path())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let owner_pid = Pid::from_raw(i32::try_from(owner.id()).unwrap()).unwrap();
        let timeout = Duration::from_secs(30);
        let started = useful_support::monotonic_now();
        let leader_path = loop {
            let (ready, pid_written) = (ready_path.is_file(), guard_pid.is_file());
            if ready && pid_written {
                break fs::read(&ready_path).and_then(|bytes| {
                    let ready: ReadyIdentity =
                        serde_json::from_slice(&bytes).map_err(io::Error::other)?;
                    Ok(Path::new("/proc").join(ready.process_group_id.to_string()))
                });
            }
            if useful_support::elapsed(started) >= timeout {
                let _ = kill_process(owner_pid, Signal::KILL);
                let _ = owner.wait();
                panic!("guard readiness timed out: ready file={ready}, pid file={pid_written}");
            }
            useful_support::sleep(WORKER_POLL_INTERVAL);
        };

        kill_process(owner_pid, Signal::KILL).unwrap();
        assert_eq!(owner.wait().unwrap().signal(), Some(Signal::KILL.as_raw()));
        let leader_path = leader_path.unwrap();
        let started = useful_support::monotonic_now();
        while leader_path.try_exists().unwrap() {
            assert!(
                useful_support::elapsed(started) < timeout,
                "guard quiescence timed out: {} still exists",
                leader_path.display()
            );
            useful_support::sleep(WORKER_POLL_INTERVAL);
        }
        assert!(
            !marker.try_exists().unwrap(),
            "stopped user code crossed the release boundary"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn guard_reaps_stopped_leader_when_writing_ready_fails() {
        let staging = tempfile::Builder::new()
            .prefix(TEMPORARY_DIRECTORY_PREFIX)
            .tempdir_in("/tmp")
            .unwrap();
        let manifest = LaunchManifest {
            program: b"/bin/true".to_vec(),
            arguments: vec![],
            streaming_standard_input: false,
            children_lock_path: None,
            step_view: None,
        };
        fs::write(
            staging.path().join(MANIFEST_FILE),
            serde_json::to_vec(&manifest).unwrap(),
        )
        .unwrap();
        let ready = staging.path().join(READY_FILE);
        fs::create_dir(&ready).unwrap();
        fs::write(ready.join("keep"), b"").unwrap();

        let status = StdCommand::new(child_guard_worker_executable().unwrap())
            .env(INTERNAL_WORKER_ENVIRONMENT, GUARD_WORKER)
            .env(INTERNAL_ROOT_ENVIRONMENT, staging.path())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .unwrap();

        let mut expected = format!("{INTERNAL_ROOT_ENVIRONMENT}=").into_bytes();
        expected.extend_from_slice(staging.path().as_os_str().as_bytes());
        let started = useful_support::monotonic_now();
        let survivors = loop {
            let survivors: Vec<_> = fs::read_dir("/proc")
                .unwrap()
                .filter_map(Result::ok)
                .filter_map(|entry| {
                    let pid = Pid::from_raw(entry.file_name().to_str()?.parse().ok()?)?;
                    let environ = fs::read(entry.path().join("environ")).ok()?;
                    environ
                        .split(|byte| *byte == 0)
                        .any(|variable| variable == expected)
                        .then_some(pid)
                })
                .collect();
            if survivors.is_empty() || useful_support::elapsed(started) >= Duration::from_secs(1) {
                break survivors;
            }
            useful_support::sleep(WORKER_POLL_INTERVAL);
        };
        for &pid in &survivors {
            let _ = kill_process(pid, Signal::KILL);
        }
        assert!(!status.success(), "{status}");
        assert!(ready.with_extension("tmp").is_file());
        assert_eq!(
            fs::read(staging.path().join(WORKER_FAILURE_FILE)).unwrap(),
            GUARD_WORKER.as_bytes()
        );
        assert!(
            survivors.is_empty(),
            "stopped leader survived: {survivors:?}"
        );
    }

    #[test]
    fn activity_lease_drop_unlocks_an_inherited_descriptor() {
        let staging = tempfile::tempdir().unwrap();
        let lease = create_activity_lease(staging.path()).unwrap();
        let inherited = lease.file.try_clone().unwrap();
        let contender = OpenOptions::new()
            .read(true)
            .write(true)
            .open(staging.path().join(ACTIVITY_LOCK_FILE))
            .unwrap();

        assert!(matches!(
            fs4::FileExt::try_lock(&contender),
            Err(fs4::TryLockError::WouldBlock)
        ));

        drop(lease);
        fs4::FileExt::try_lock(&contender).unwrap();
        drop(inherited);
    }

    #[test]
    fn exit_between_child_and_identity_observations_is_still_a_zombie() {
        let identity =
            AuthenticatedProcessGroup::new(Pid::from_raw(41).unwrap(), "start-identity".to_owned())
                .unwrap();
        let mut exit_observations = [false, true].into_iter();

        assert_eq!(
            observe_owned_leader_with(&identity, &UnavailableInspector, || {
                Ok(exit_observations.next().unwrap())
            })
            .unwrap(),
            ProcessIdentityObservation::Exact {
                leader: LeaderState::Zombie
            }
        );
        assert_eq!(exit_observations.next(), None);
    }

    #[cfg(any(target_os = "linux", target_vendor = "apple"))]
    fn wait_for_fixture_file(path: &Path) {
        let started = useful_support::monotonic_now();
        while !path.is_file() {
            assert!(useful_support::elapsed(started) < Duration::from_secs(5));
            // Files are the synchronization ABI between independently executing test binaries;
            // there is no in-process notification primitive at this operating-system boundary.
            useful_support::sleep(WORKER_POLL_INTERVAL);
        }
    }

    #[cfg(any(target_os = "linux", target_vendor = "apple"))]
    fn fixture_pid(path: &Path) -> Pid {
        let raw = fs::read_to_string(path).unwrap().trim().parse().unwrap();
        Pid::from_raw(raw).unwrap()
    }

    #[cfg(any(target_os = "linux", target_vendor = "apple"))]
    const ESCAPEE_PID_FILE: &str = "USEFUL_GUARD_TEST_ESCAPEE_PID_FILE";

    #[cfg(any(target_os = "linux", target_vendor = "apple"))]
    #[test]
    #[ignore = "launched as the guarded leader that starts a new session's process"]
    #[expect(
        clippy::zombie_processes,
        reason = "the test checks that this descendant outlives the leader and stops it afterwards"
    )]
    fn session_escape_leader_fixture() {
        let pid_file = PathBuf::from(std::env::var_os(ESCAPEE_PID_FILE).unwrap());
        StdCommand::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "workflow::child_guard::tests::session_escape_descendant_fixture",
                "--ignored",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        wait_for_fixture_file(&pid_file);
    }

    #[cfg(any(target_os = "linux", target_vendor = "apple"))]
    #[test]
    #[ignore = "launched as the descendant that leaves the guarded process group"]
    fn session_escape_descendant_fixture() {
        rustix::process::setsid().unwrap();
        let pid_file = PathBuf::from(std::env::var_os(ESCAPEE_PID_FILE).unwrap());
        write_atomic(&pid_file, getpid().as_raw_pid().to_string().as_bytes()).unwrap();
        loop {
            std::thread::park();
        }
    }

    #[cfg(any(target_os = "linux", target_vendor = "apple"))]
    #[tokio::test]
    async fn step_group_quiesces_without_stopping_a_descendant_in_a_new_session() {
        struct KillEscapeeOnDrop(PathBuf);

        impl Drop for KillEscapeeOnDrop {
            fn drop(&mut self) {
                if self.0.is_file() {
                    let _ = kill_process(fixture_pid(&self.0), Signal::KILL);
                }
            }
        }

        let fixture = tempfile::tempdir().unwrap();
        let escapee = KillEscapeeOnDrop(fixture.path().join("escapee.pid"));
        let arguments = [
            OsString::from("--exact"),
            OsString::from("workflow::child_guard::tests::session_escape_leader_fixture"),
            OsString::from("--ignored"),
        ];
        let environment = [(
            OsString::from(ESCAPEE_PID_FILE),
            escapee.0.as_os_str().to_owned(),
        )];
        let cancellation = ChildGuardCancellation::default();
        let mut outer = StoppedChildGuard::spawn_cancellable(
            &std::env::current_exe().unwrap(),
            &arguments,
            &environment,
            None,
            None,
            &cancellation,
            |_| Ok(()),
        )
        .unwrap();
        outer.continue_execution_cancellable(&cancellation).unwrap();

        assert!(outer.wait().await.unwrap().success());
        assert!(process_group_is_quiescent(outer.identity().process_group()));
        let escapee_pid = fixture_pid(&escapee.0);
        assert_eq!(rustix::process::test_kill_process(escapee_pid), Ok(()));
        assert_eq!(rustix::process::getsid(Some(escapee_pid)), Ok(escapee_pid));
    }

    #[cfg(target_os = "linux")]
    fn fixture_process_state(process: Pid) -> Option<String> {
        fs::read_to_string(format!("/proc/{}/stat", process.as_raw_pid()))
            .ok()
            .and_then(|stat| {
                stat.rsplit_once(") ")
                    .and_then(|(_, fields)| fields.split_ascii_whitespace().next())
                    .map(str::to_owned)
            })
    }

    #[cfg(target_os = "linux")]
    fn assert_fixture_process_group(process_group: Pid, members: &[Pid]) {
        for member in members {
            assert_eq!(rustix::process::getpgid(Some(*member)), Ok(process_group));
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "launched as the nested process-group execution owner"]
    fn nested_process_group_owner_fixture() {
        let root = PathBuf::from(std::env::var_os(NESTED_FIXTURE_ROOT).unwrap());
        let executable = std::env::current_exe().unwrap();
        let mut reports = Vec::new();

        for ordinal in 0..2 {
            let leader_pid_path = root.join(format!("leader-{ordinal}.pid"));
            let leader_ready = root.join(format!("leader-{ordinal}.ready"));
            let leader_interrupted = root.join(format!("leader-{ordinal}.interrupted"));
            let descendant_pid_path = root.join(format!("descendant-{ordinal}.pid"));
            let descendant_ready = root.join(format!("descendant-{ordinal}.ready"));
            let descendant_interrupted = root.join(format!("descendant-{ordinal}.interrupted"));
            let mut leader = StdCommand::new(&executable)
                .args([
                    "--exact",
                    NESTED_LEADER_FIXTURE,
                    "--ignored",
                    "--test-threads=1",
                ])
                .env("USEFUL_NESTED_LEADER_PID", &leader_pid_path)
                .env("USEFUL_NESTED_LEADER_READY", &leader_ready)
                .env("USEFUL_NESTED_LEADER_INTERRUPTED", &leader_interrupted)
                .env("USEFUL_NESTED_DESCENDANT_PID", &descendant_pid_path)
                .env("USEFUL_NESTED_DESCENDANT_READY", &descendant_ready)
                .env(
                    "USEFUL_NESTED_DESCENDANT_INTERRUPTED",
                    &descendant_interrupted,
                )
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .process_group(0)
                .spawn()
                .unwrap();
            let leader_pid = Pid::from_raw(i32::try_from(leader.id()).unwrap()).unwrap();
            wait_for_fixture_file(&leader_ready);
            wait_for_fixture_file(&descendant_ready);
            let descendant_pid = fixture_pid(&descendant_pid_path);
            assert_eq!(fixture_pid(&leader_pid_path), leader_pid);
            assert_fixture_process_group(leader_pid, &[leader_pid, descendant_pid]);
            let before_leader_state = fixture_process_state(leader_pid);
            let before_descendant_state = fixture_process_state(descendant_pid);

            kill_process_group(leader_pid, Signal::INT).unwrap();
            wait_for_fixture_file(&leader_interrupted);
            wait_for_fixture_file(&descendant_interrupted);
            assert_fixture_process_group(leader_pid, &[leader_pid, descendant_pid]);

            kill_process_group(leader_pid, Signal::KILL).unwrap();
            assert!(!leader.wait().unwrap().success());
            let started = useful_support::monotonic_now();
            while !process_group_is_quiescent(leader_pid) {
                assert!(useful_support::elapsed(started) < Duration::from_secs(5));
                // Process-group disappearance has no event descriptor, so this bounded poll is
                // the unavoidable kernel-observation boundary for the regression fixture.
                useful_support::sleep(WORKER_POLL_INTERVAL);
            }
            reports.push(serde_json::json!({
                "processGroup": leader_pid.as_raw_pid(),
                "before": [
                    {
                        "pid": leader_pid.as_raw_pid(),
                        "processGroup": leader_pid.as_raw_pid(),
                        "state": before_leader_state,
                    },
                    {
                        "pid": descendant_pid.as_raw_pid(),
                        "processGroup": leader_pid.as_raw_pid(),
                        "state": before_descendant_state,
                    }
                ],
                "after": [
                    {
                        "pid": leader_pid.as_raw_pid(),
                        "processGroup": rustix::process::getpgid(Some(leader_pid))
                            .ok()
                            .map(Pid::as_raw_pid),
                        "state": fixture_process_state(leader_pid),
                    },
                    {
                        "pid": descendant_pid.as_raw_pid(),
                        "processGroup": rustix::process::getpgid(Some(descendant_pid))
                            .ok()
                            .map(Pid::as_raw_pid),
                        "state": fixture_process_state(descendant_pid),
                    }
                ],
                "groupQuiescent": true,
            }));
        }

        fs::write(
            root.join("report.json"),
            serde_json::to_vec(&reports).unwrap(),
        )
        .unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "launched as the nested process-group leader"]
    fn nested_process_group_leader_fixture() {
        let interrupted = std::env::var_os("USEFUL_NESTED_LEADER_INTERRUPTED").unwrap();
        crate::workflow::test_support::process_fixture_interrupt_handler(move || {
            fs::write(interrupted, b"interrupted\n").unwrap();
        });
        fs::write(
            std::env::var_os("USEFUL_NESTED_LEADER_PID").unwrap(),
            format!("{}\n", std::process::id()),
        )
        .unwrap();
        let mut descendant = StdCommand::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                NESTED_DESCENDANT_FIXTURE,
                "--ignored",
                "--test-threads=1",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        fs::write(
            std::env::var_os("USEFUL_NESTED_LEADER_READY").unwrap(),
            b"ready\n",
        )
        .unwrap();
        let _ = descendant.wait();
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "launched as the nested interrupt-resistant descendant"]
    fn nested_stubborn_descendant_fixture() {
        let interrupted = crate::workflow::test_support::process_fixture_interrupt_receiver();
        fs::write(
            std::env::var_os("USEFUL_NESTED_DESCENDANT_PID").unwrap(),
            format!("{}\n", std::process::id()),
        )
        .unwrap();
        fs::write(
            std::env::var_os("USEFUL_NESTED_DESCENDANT_READY").unwrap(),
            b"ready\n",
        )
        .unwrap();
        interrupted.recv().unwrap();
        fs::write(
            std::env::var_os("USEFUL_NESTED_DESCENDANT_INTERRUPTED").unwrap(),
            b"interrupted\n",
        )
        .unwrap();
        loop {
            std::thread::park();
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "launched as the unrelated sibling process"]
    fn unrelated_sibling_fixture() {
        fs::write(
            std::env::var_os("USEFUL_UNRELATED_SIBLING_READY").unwrap(),
            b"ready\n",
        )
        .unwrap();
        loop {
            std::thread::park();
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn nested_groups_settle_twice_and_spare_an_unrelated_group() {
        let fixture = tempfile::tempdir().unwrap();
        let sibling_ready = fixture.path().join("sibling.ready");
        let mut sibling_command = StdCommand::new(std::env::current_exe().unwrap());
        sibling_command
            .args([
                "--exact",
                UNRELATED_SIBLING_FIXTURE,
                "--ignored",
                "--test-threads=1",
            ])
            .env("USEFUL_UNRELATED_SIBLING_READY", &sibling_ready)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let mut sibling = crate::process::ManagedProcessGroup::spawn(&mut sibling_command).unwrap();
        wait_for_fixture_file(&sibling_ready);
        let sibling_pid = Pid::from_raw(i32::try_from(sibling.child_mut().id()).unwrap()).unwrap();

        let arguments = [
            OsString::from("--exact"),
            OsString::from(NESTED_OWNER_FIXTURE),
            OsString::from("--ignored"),
            OsString::from("--test-threads=1"),
        ];
        let environment = [(
            OsString::from(NESTED_FIXTURE_ROOT),
            fixture.path().as_os_str().to_owned(),
        )];
        let cancellation = ChildGuardCancellation::default();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let mut outer = {
            // Tokio process registration needs an entered runtime, but the blocking launch
            // handshake remains on this synchronous test thread.
            let _runtime_context = runtime.enter();
            StoppedChildGuard::spawn_cancellable(
                &std::env::current_exe().unwrap(),
                &arguments,
                &environment,
                None,
                None,
                &cancellation,
                |_| Ok(()),
            )
            .unwrap()
        };
        let outer_group = outer.identity().process_group();
        let mut standard_output = outer.take_stdout().unwrap();
        let mut standard_error = outer.take_stderr().unwrap();
        outer.continue_execution_cancellable(&cancellation).unwrap();

        let (waited, output, errors) = runtime.block_on(async {
            let output = tokio::spawn(async move {
                let mut bytes = Vec::new();
                standard_output.read_to_end(&mut bytes).await.unwrap();
                bytes
            });
            let errors = tokio::spawn(async move {
                let mut bytes = Vec::new();
                standard_error.read_to_end(&mut bytes).await.unwrap();
                bytes
            });
            let waited = tokio::select! {
                result = outer.wait() => Some(result),
                () = useful_support::async_sleep(Duration::from_secs(10)) => None,
            };
            if waited.is_none() {
                let _ = outer.force_stop().await;
            }
            (waited, output.await.unwrap(), errors.await.unwrap())
        });
        let outer_status = waited
            .unwrap_or_else(|| {
                panic!(
                    "nested owner did not settle; stdout={}; stderr={}",
                    String::from_utf8_lossy(&output),
                    String::from_utf8_lossy(&errors)
                )
            })
            .unwrap();

        let sibling_survived = sibling.try_wait().unwrap().is_none();
        let sibling_group = rustix::process::getpgid(Some(sibling_pid)).ok();
        sibling.terminate();

        assert!(outer_status.success());
        assert!(process_group_is_quiescent(outer_group));
        assert!(sibling_survived);
        assert_eq!(sibling_group, Some(sibling_pid));
        let report: serde_json::Value =
            serde_json::from_slice(&fs::read(fixture.path().join("report.json")).unwrap()).unwrap();
        let executions = report.as_array().unwrap();
        assert_eq!(executions.len(), 2);
        for execution in executions {
            assert_eq!(execution["groupQuiescent"], true);
            assert_eq!(execution["before"].as_array().unwrap().len(), 2);
            assert!(
                execution["before"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .all(|member| {
                        member["processGroup"] == execution["processGroup"]
                            && member["state"].as_str().is_some_and(|state| state != "Z")
                    })
            );
            assert!(
                execution["after"].as_array().unwrap().iter().all(|member| {
                    member["processGroup"].is_null() && member["state"].is_null()
                })
            );
            assert_ne!(execution["processGroup"], sibling_pid.as_raw_pid());
        }
        assert_ne!(executions[0]["processGroup"], executions[1]["processGroup"]);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn unavailable_inspection_fails_closed_and_quiesces_descendants() {
        let staging = tempfile::tempdir().unwrap();
        let descendant_file = staging.path().join("descendant.pid");
        let mut leader = StdCommand::new("/bin/sh")
            .arg("-c")
            .arg(format!(
                "sleep 300 & descendant=$!; printf '%s\\n' \"$descendant\" > {}; wait \"$descendant\"",
                descendant_file.display()
            ))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .process_group(0)
            .spawn()
            .unwrap();
        let leader_pid = Pid::from_raw(i32::try_from(leader.id()).unwrap()).unwrap();
        let identity = capture_process_group_identity(leader_pid).unwrap();
        for _ in 0..500 {
            if descendant_file.is_file() {
                break;
            }
            useful_support::sleep(Duration::from_millis(10));
        }
        let (_owner_event, owner_events) = mpsc::channel();

        assert!(
            monitor_guarded_child(
                staging.path(),
                &identity,
                &mut leader,
                &owner_events,
                &UnavailableInspector,
                Some(WORKER_BOUNDARY_TIMEOUT),
            )
            .is_err()
        );

        assert!(staging.path().join(QUIESCED_FILE).is_file());
        assert!(process_group_is_quiescent(identity.process_group()));
    }
}
