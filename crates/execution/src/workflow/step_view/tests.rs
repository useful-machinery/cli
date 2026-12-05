use std::fs;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::process::ExitStatusExt;
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::Duration;

use rustix::process::{Pid, Signal, getegid, geteuid, kill_process_group};

use super::{
    StepView, StepViewError, StepViewRoot, linux, linux::WorkerError, step_views_supported,
};
use crate::process::start_in_new_session;

fn shell(script: &str, root: &Path) -> Command {
    let mut command = Command::new("/bin/sh");
    command
        .args(["-eu", "-c", script])
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap())
        .current_dir(root);
    command
}

fn wait(mut child: Child) -> ExitStatus {
    let started = useful_support::monotonic_now();
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            return status;
        }
        if useful_support::elapsed(started) > Duration::from_secs(10) {
            let group = Pid::from_raw(i32::try_from(child.id()).unwrap()).unwrap();
            let _ = kill_process_group(group, Signal::KILL);
            let _ = child.wait();
            panic!("step view worker did not exit");
        }
        useful_support::sleep(Duration::from_millis(10));
    }
}

#[test]
fn a_host_refusal_and_a_missing_probe_worker_are_distinct() {
    let denied_namespace = StepViewError {
        stage: "unshare".into(),
        error: std::io::Error::from_raw_os_error(rustix::io::Errno::PERM.raw_os_error()),
    };
    let missing_worker = StepViewError {
        stage: "probe".into(),
        error: std::io::Error::from_raw_os_error(rustix::io::Errno::NOENT.raw_os_error()),
    };

    assert!(denied_namespace.is_host_refusal());
    assert!(!missing_worker.is_host_refusal());
}

#[test]
fn launcher_preflight_requires_the_prepared_hidden_directory() {
    let prepared = tempfile::tempdir().unwrap();
    let replacement = tempfile::tempdir().unwrap();
    let root = StepViewRoot::from_directory(
        prepared.path().to_owned(),
        &fs::File::open(prepared.path()).unwrap(),
    )
    .unwrap();

    let mut normal = StepView::with_hidden(vec![root.clone()]);
    linux::preflight(&normal).unwrap();

    let mut mismatched = root.clone();
    mismatched.path = replacement.path().to_owned();
    let error = linux::preflight(&StepView::with_hidden(vec![mismatched])).unwrap_err();
    assert_eq!(error.stage(), "hidden_directory");

    let allowed = prepared.path().join("allowed");
    fs::create_dir(&allowed).unwrap();
    normal.visible = vec![allowed];
    linux::preflight(&normal).unwrap();

    normal.visible = vec![replacement.path().to_owned()];
    assert_eq!(
        linux::preflight(&normal).unwrap_err().stage(),
        "visible_directory"
    );
    let overlap = StepView::with_hidden(vec![root.clone(), root]);
    assert_eq!(
        linux::preflight(&overlap).unwrap_err().stage(),
        "hidden_directory"
    );
    let cwd = StepViewRoot::open(&std::env::current_dir().unwrap()).unwrap();
    assert_eq!(
        linux::preflight(&StepView::with_hidden(vec![cwd]))
            .unwrap_err()
            .stage(),
        "hidden_directory"
    );
}

#[test]
fn supervised_step_view_roots_preserve_path_bytes_and_refuse_bad_configuration() {
    let temporary = tempfile::tempdir().unwrap();
    let path = temporary
        .path()
        .join(std::ffi::OsStr::from_bytes(b"sign:ins\xff"));
    fs::create_dir(&path).unwrap();
    let root = StepViewRoot::open(&path).unwrap();
    let encoded = serde_json::to_vec(std::slice::from_ref(&root)).unwrap();
    let view = StepView::from_encoded_roots(&encoded);
    assert_eq!(view, StepView::with_hidden(vec![root]));
    linux::preflight(&view).unwrap();

    let malformed = StepView::from_encoded_roots(b"unstructured path");
    assert_eq!(
        linux::preflight(&malformed).unwrap_err().stage(),
        "hidden_directory"
    );
}

#[test]
fn only_the_bound_directory_is_visible_and_writable() {
    let temporary = tempfile::tempdir().unwrap();
    let hidden = temporary.path().join("sign-ins");
    let ada = hidden.join("ada");
    let bob = hidden.join("bob");
    fs::create_dir_all(&ada).unwrap();
    fs::create_dir(&bob).unwrap();
    fs::write(ada.join("marker"), "Ada").unwrap();
    fs::write(bob.join("marker"), "Bob").unwrap();
    let mut view = StepView::with_hidden(vec![StepViewRoot::open(&hidden).unwrap()]);
    view.visible = vec![bob.clone()];
    let launcher = view
        .worker_command(&shell(
            "ls -A sign-ins > listing; cat sign-ins/bob/marker > read; \
             printf changed > sign-ins/bob/marker; test ! -r sign-ins/ada/marker; \
             test ! -e /proc/self/fd/9",
            temporary.path(),
        ))
        .unwrap();
    let mut command = shell("exec 9<sign-ins/ada/marker; exec \"$@\"", temporary.path());
    command
        .arg("inherit-descriptor")
        .arg(launcher.get_program())
        .args(launcher.get_args())
        .env_clear()
        .envs(
            launcher
                .get_envs()
                .filter_map(|(name, value)| Some((name, value?))),
        );
    start_in_new_session(&mut command);

    assert!(wait(command.spawn().unwrap()).success());
    assert_eq!(
        fs::read_to_string(temporary.path().join("listing")).unwrap(),
        "bob\n"
    );
    assert_eq!(
        fs::read_to_string(temporary.path().join("read")).unwrap(),
        "Bob"
    );
    assert_eq!(fs::read_to_string(bob.join("marker")).unwrap(), "changed");
    assert_eq!(fs::read_to_string(ada.join("marker")).unwrap(), "Ada");
}

#[test]
fn program_has_the_same_identity_without_capabilities_or_host_processes() {
    let temporary = tempfile::tempdir().unwrap();
    let mut program = shell(
        "cat /proc/self/status > status; test ! -e /proc/\"$TEST_PID\"",
        temporary.path(),
    );
    program.env("TEST_PID", std::process::id().to_string());
    let mut command = StepView::default().worker_command(&program).unwrap();
    start_in_new_session(&mut command);

    assert!(wait(command.spawn().unwrap()).success());
    let status = fs::read_to_string(temporary.path().join("status")).unwrap();
    let field = |name| {
        status
            .lines()
            .find_map(|line| {
                let (key, value) = line.split_once(':')?;
                (key == name).then_some(value.trim())
            })
            .unwrap()
    };
    for capability in ["CapInh", "CapPrm", "CapEff", "CapAmb"] {
        assert_eq!(u64::from_str_radix(field(capability), 16).unwrap(), 0);
    }
    for (name, expected) in [("Uid", geteuid().as_raw()), ("Gid", getegid().as_raw())] {
        let ids: Vec<u32> = field(name)
            .split_whitespace()
            .map(|value| value.parse().unwrap())
            .collect();
        assert_eq!(ids, [expected; 4], "{name}");
    }
    assert_eq!(field("NoNewPrivs"), "1");
}

#[test]
fn launcher_preserves_exit_code_and_signal() {
    let temporary = tempfile::tempdir().unwrap();
    for (script, code, signal) in [
        ("exit 7", Some(7), None),
        ("kill -TERM $$", None, Some(libc::SIGTERM)),
        ("kill -PIPE $$", None, Some(libc::SIGPIPE)),
    ] {
        let mut command = StepView::default()
            .worker_command(&shell(script, temporary.path()))
            .unwrap();
        start_in_new_session(&mut command);

        let status = wait(command.spawn().unwrap());
        assert_eq!(status.code(), code);
        assert_eq!(status.signal(), signal);
    }
}

#[test]
fn group_interrupt_reaches_program_and_launcher_reports_its_status() {
    let temporary = tempfile::tempdir().unwrap();
    let mut command = StepView::default()
        .worker_command(&shell(
            "trap 'printf interrupted > witness; exit 7' INT; touch ready; \
             while :; do sleep 1; done",
            temporary.path(),
        ))
        .unwrap();
    start_in_new_session(&mut command);
    let mut child = command.spawn().unwrap();
    let group = Pid::from_raw(i32::try_from(child.id()).unwrap()).unwrap();
    let started = useful_support::monotonic_now();
    while !temporary.path().join("ready").exists() {
        assert_eq!(child.try_wait().unwrap(), None);
        if useful_support::elapsed(started) > Duration::from_secs(10) {
            let _ = kill_process_group(group, Signal::KILL);
            let _ = child.wait();
            panic!("step view program did not become ready");
        }
        useful_support::sleep(Duration::from_millis(10));
    }

    kill_process_group(group, Signal::INT).unwrap();
    assert_eq!(wait(child).code(), Some(7));
    assert_eq!(
        fs::read_to_string(temporary.path().join("witness")).unwrap(),
        "interrupted"
    );
}

#[test]
fn unexecutable_program_reports_errno_at_start() {
    let temporary = tempfile::tempdir().unwrap();
    let program = Command::new(temporary.path().join("absent"));
    let mut command = StepView::default().worker_command(&program).unwrap();
    start_in_new_session(&mut command);
    let output = command.stderr(Stdio::piped()).output().unwrap();

    assert_eq!(output.status.code(), Some(1));
    let error: WorkerError = serde_json::from_slice(&output.stderr).unwrap();
    assert_eq!(error.stage, "start_program");
    assert_eq!(error.errno, Some(libc::ENOENT));
}

#[test]
fn support_probe_runs_the_namespace_workers() {
    step_views_supported().unwrap();
}
