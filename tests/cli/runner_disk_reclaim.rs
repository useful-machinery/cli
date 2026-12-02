use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde_json::{Value, json};

use super::assignment::{
    AssignmentFixture, AssignmentSession, execution_transitions, release_step_gate, runner_status,
};
use super::runner_control::{overview, socket_path};
use super::runner_prune::cache_file;
use super::runner_work_root::{private_directory, update_config};
use super::{monotonic_now, poll_until, run};

const MIB: u64 = 1024 * 1024;
const WRITTEN_MIB: u64 = 256;
const WRITTEN_BYTES: u64 = WRITTEN_MIB * MIB;
const CACHE_MAXIMUM: u64 = 2 * WRITTEN_BYTES;
const DISK_READ_BOUND: Duration = Duration::from_secs(40);

fn configure_cache(session: &AssignmentSession, path: &Path, minimum: u64) {
    update_config(session.config_path(), |config| {
        config["minimumFreeDiskBytes"] = minimum.into();
        config["buildCaches"] = json!([{"path": path, "maximumBytes": CACHE_MAXIMUM}]);
    });
}

fn disk_status(socket: &Path) -> Value {
    runner_status(socket).unwrap()["status"]["disk"].clone()
}

fn reclaim_line(session: &AssignmentSession) -> String {
    let output = run(&["runner", "show", "--config", session.config_path()]);
    assert!(output.status.success(), "{output:?}");
    let stdout = String::from_utf8(output.stdout).unwrap();
    stdout
        .lines()
        .find(|line| line.starts_with("disk reclaim:"))
        .unwrap_or_else(|| panic!("runner show gave no reclaim reason: {stdout}"))
        .to_owned()
}

fn events(socket: &Path) -> Vec<Value> {
    // The overview displays newest first. Check the order the runner recorded them in.
    overview(socket)["events"]
        .as_array()
        .unwrap()
        .iter()
        .rev()
        .filter(|event| {
            event["kind"]
                .as_str()
                .is_some_and(|kind| kind.starts_with("disk_"))
        })
        .cloned()
        .collect()
}

fn event_kinds(events: &[Value]) -> Vec<&str> {
    events
        .iter()
        .map(|event| event["kind"].as_str().unwrap())
        .collect()
}

#[tokio::test]
async fn startup_reclaim_empties_cache_and_reports_that_the_disk_remains_low() {
    let mut session = AssignmentSession::connect(None, None, |_, _| None, &[]).await;
    let cache = tempfile::tempdir().unwrap();
    let marker = cache.path().join("CACHEDIR.TAG");
    fs::write(&marker, b"cache marker").unwrap();
    let nested = cache.path().join("nested");
    fs::create_dir(&nested).unwrap();
    let empty = cache.path().join("empty");
    fs::create_dir(&empty).unwrap();
    cache_file(cache.path(), "old-file", 2);
    cache_file(&nested, "new-file", 1);
    configure_cache(&session, cache.path(), 9_007_199_254_740_991);
    session.restart().await;

    let socket = socket_path(session.config_path());
    let disk_events = poll_until(
        "the runner to report a reclaim that ran out of files",
        || events(&socket),
        |events| {
            events
                .last()
                .is_some_and(|event| event["kind"] == "disk_reclaim_short")
        },
    );
    assert_eq!(
        event_kinds(&disk_events),
        ["disk_space_low", "disk_reclaimed", "disk_reclaim_short"]
    );
    assert!(disk_events[1]["removedBytes"].as_u64().unwrap() > 0);
    assert_eq!(disk_events[2]["reclaimCause"], "caches_exhausted");
    assert_eq!(fs::read(&marker).unwrap(), b"cache marker");
    assert_eq!(fs::read_dir(cache.path()).unwrap().count(), 2);
    assert!(fs::read_dir(empty).unwrap().next().is_none());
    assert!(!nested.exists());

    let status = poll_until(
        "the restarted runner to finish connecting",
        || runner_status(&socket),
        |answer| {
            answer
                .as_ref()
                .is_ok_and(|answer| answer["status"]["connectionState"] == "connected")
        },
    )
    .unwrap();
    let disk = &status["status"]["disk"];
    assert_eq!(disk["low"], true, "{disk}");
    assert_eq!(disk["reclaimShort"], "caches_exhausted", "{disk}");
    reclaim_line(&session);
}

fn available_bytes(path: &Path) -> io::Result<u64> {
    let space = rustix::fs::statvfs(path)?;
    Ok(space.f_bavail.saturating_mul(space.f_frsize))
}

fn isolated_disk(ordinary: &Path) -> Option<tempfile::TempDir> {
    #[cfg(target_os = "linux")]
    {
        use nix::sys::statfs::{TMPFS_MAGIC, statfs};

        // The Linux Nix sandbox has its own /dev/shm, separate from the driver's /tmp.
        let mount = Path::new("/dev/shm");
        if statfs(mount).ok()?.filesystem_type() != TMPFS_MAGIC {
            return None;
        }
        let disk = tempfile::tempdir_in(mount).ok()?;
        let separate = disk.path().metadata().ok()?.dev() != ordinary.metadata().unwrap().dev();
        (separate && available_bytes(disk.path()).ok()? >= 2 * WRITTEN_BYTES).then_some(disk)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = ordinary;
        None
    }
}

struct ReclaimDisk {
    work_root: PathBuf,
    cache: PathBuf,
    minimum: u64,
    isolated: Option<tempfile::TempDir>,
}

impl ReclaimDisk {
    fn new(ordinary: &Path) -> Self {
        let isolated = isolated_disk(ordinary);
        let root = isolated.as_ref().map_or(ordinary, tempfile::TempDir::path);
        let work_root = root.join("work");
        let cache = root.join("cache");
        private_directory(&work_root);
        fs::create_dir(&cache).unwrap();
        assert_eq!(
            work_root.metadata().unwrap().dev(),
            cache.metadata().unwrap().dev()
        );
        let available = available_bytes(&work_root).unwrap();
        assert!(
            available >= 2 * WRITTEN_BYTES,
            "the work root's disk needs room for the cache write: {available} bytes free"
        );
        Self {
            work_root,
            cache,
            minimum: available - WRITTEN_BYTES / 2,
            isolated,
        }
    }

    fn require_space(&self, phase: &str, low: bool) -> Result<(), String> {
        let available = available_bytes(&self.work_root).unwrap();
        if (available < self.minimum) == low {
            return Ok(());
        }
        let minimum = self.minimum;
        let detail = format!(
            "{phase}: {available} bytes available, minimum {minimum}, expected low = {low}"
        );
        assert!(
            self.isolated.is_none(),
            "isolated disk changed unexpectedly: {detail}"
        );
        Err(detail)
    }
}

struct LowDiskRun {
    session: AssignmentSession,
    fixture: AssignmentFixture,
    disk: ReclaimDisk,
    _files: tempfile::TempDir,
    cache_file: PathBuf,
    result: PathBuf,
    socket: PathBuf,
}

impl LowDiskRun {
    async fn hold_second_step() -> Result<Self, String> {
        let files = tempfile::tempdir().unwrap();
        let disk = ReclaimDisk::new(files.path());
        let cache_file = disk.cache.join("allocated");
        let gate = files.path().join("release-first");
        nix::unistd::mkfifo(&gate, nix::sys::stat::Mode::S_IRWXU).unwrap();
        let first_result = files.path().join("first-result");
        let result = files.path().join("second-result");
        let workflow = json!({
            "schemaVersion": 1,
            "steps": {
                "first": {
                    "kind": "cmd",
                    "command": {"argv": [
                        "sh", "-ec",
                        r#"dd if=/dev/urandom of="$1" bs=1048576 count="$2"; printf 'first result' > "$3"; read -r release < "$4""#,
                        "fill-cache", cache_file, WRITTEN_MIB.to_string(), first_result, gate
                    ]}
                },
                "second": {
                    "kind": "cmd", "dependsOn": ["first"],
                    "command": {"argv": [
                        "sh", "-ec", r#"cp "$2" "$3"; test ! -e "$1""#,
                        "use-first-result", cache_file, first_result, result
                    ]}
                }
            }
        });
        let fixture = AssignmentFixture::two_invocation_workflow(&workflow.to_string(), false);
        let mut session = fixture.connect(None).await;
        let socket = socket_path(session.config_path());
        let minimum = disk.minimum;
        configure_cache(&session, &disk.cache, minimum);
        update_config(session.config_path(), |config| {
            config["workRoot"] = json!(disk.work_root);
        });
        session.restart().await;
        let starting_disk = poll_until(
            "the initial free-space reading",
            || disk_status(&socket),
            |status| status["availableBytes"].is_u64(),
        );
        disk.require_space("before offering the assignment", false)?;
        assert_eq!(starting_disk["low"], false, "{starting_disk}");
        session.start(&fixture.offer).await;

        poll_until(
            "the first command to fill its cache",
            || first_result.is_file(),
            |ready| *ready,
        );
        let allocation = fs::metadata(&cache_file).unwrap();
        assert_eq!(allocation.len(), WRITTEN_BYTES);
        assert!(allocation.blocks() * 512 >= WRITTEN_BYTES);
        let deadline = monotonic_now() + DISK_READ_BOUND;
        loop {
            session.flush_observations().await;
            let disk_events = events(&socket);
            if let Some(short) = disk_events
                .iter()
                .find(|event| event["kind"] == "disk_reclaim_short")
            {
                assert_eq!(
                    event_kinds(&disk_events),
                    ["disk_space_low", "disk_reclaim_short"]
                );
                assert_eq!(short["reclaimCause"], "steps_running");
                assert_eq!(short["minimumFreeBytes"], minimum);
                assert!(short["availableBytes"].as_u64().unwrap() < minimum);
                break;
            }
            if monotonic_now() >= deadline {
                assert!(cache_file.is_file());
                let space = disk.require_space("while the first step holds the cache", true);
                release_step_gate(&gate);
                space?;
                panic!("missing low-disk shortfall: {disk_events:?}");
            }
            session
                .observe_until(monotonic_now() + Duration::from_secs(1))
                .await;
        }
        assert_eq!(fs::metadata(&cache_file).unwrap().len(), WRITTEN_BYTES);
        let status = disk_status(&socket);
        assert_eq!(status["reclaimShort"], "steps_running", "{status}");
        reclaim_line(&session);

        let space = disk.require_space("before releasing the first step", true);
        release_step_gate(&gate);
        space?;
        session
            .expect_matching(&fixture.offer, "execution_transition", |frame| {
                frame["payload"]["workflowEvent"]["stepId"] == "second"
                    && frame["payload"]["workflowEvent"]["to"] == "starting"
            })
            .await;
        assert!(cache_file.is_file());
        disk.require_space("as the second step reaches starting", true)?;
        let status = disk_status(&socket);
        assert_eq!(status["low"], true, "{status}");
        assert!(!result.exists());

        Ok(Self {
            session,
            fixture,
            disk,
            _files: files,
            cache_file,
            result,
            socket,
        })
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "a shared-disk trial checks physical free space while awaiting the runner's real polling cycle"
    )]
    async fn wait_for_recovery(&mut self) -> Result<Value, String> {
        let running = self.session.until_before_ack_within(
            "the second step to run after reclaim",
            DISK_READ_BOUND,
            |frame| {
                frame["type"] == "execution_transition"
                    && is_step_transition(&frame["payload"], "second", "running")
            },
        );
        if self.disk.isolated.is_some() {
            return Ok(running.await);
        }
        let exhausted_on_shared_disk = async {
            loop {
                tokio::time::sleep(Duration::from_secs(1)).await;
                if !self.cache_file.exists()
                    && disk_status(&self.socket)["reclaimShort"] == "caches_exhausted"
                    && let Err(movement) = self
                        .disk
                        .require_space("after reclaim emptied the cache", false)
                {
                    return movement;
                }
            }
        };
        tokio::select! {
            frame = running => Ok(frame),
            movement = exhausted_on_shared_disk => Err(movement),
        }
    }
}

fn is_step_transition(payload: &Value, step: &str, state: &str) -> bool {
    payload["workflowEvent"]["stepId"] == step && payload["workflowEvent"]["to"] == state
}

// Only a filesystem observation that invalidated the shared-disk setup can repeat the trial.
async fn run_disk_trial(check: impl AsyncFn(LowDiskRun) -> Result<(), String>) {
    const MAX_TRIALS: usize = 2;

    for trial in 1..=MAX_TRIALS {
        let result = match LowDiskRun::hold_second_step().await {
            Ok(run) => check(run).await,
            Err(movement) => Err(movement),
        };
        match result {
            Ok(()) => return,
            Err(movement) => {
                assert!(
                    trial < MAX_TRIALS,
                    "the shared disk changed again: {movement}"
                );
                eprintln!("repeating the shared-disk trial: {movement}");
            }
        }
    }
}

// SC-RUNNERDISK-3: the serving runner reclaims an under-bound cache between two commands.
#[tokio::test]
async fn a_held_step_reclaims_its_cache_then_starts_the_next_step_on_the_same_attempt() {
    run_disk_trial(verify_recovery).await;
}

async fn verify_recovery(mut trial: LowDiskRun) -> Result<(), String> {
    let running = trial.wait_for_recovery().await?;
    let LowDiskRun {
        _files,
        cache_file,
        result,
        socket,
        fixture,
        mut session,
        ..
    } = trial;
    session.socket.acknowledge(&running).await.unwrap();
    let first = execution_transitions(&session.observed)
        .find(|payload| is_step_transition(payload, "first", "succeeded"))
        .expect("the first step succeeded");
    assert_eq!(first["attemptId"], fixture.offer["payload"]["attemptId"]);
    assert_eq!(running["payload"]["attemptId"], first["attemptId"]);
    session.finish(&fixture.offer, "succeeded").await;

    let disk_events = events(&socket);
    assert_eq!(
        event_kinds(&disk_events),
        [
            "disk_space_low",
            "disk_reclaim_short",
            "disk_reclaimed",
            "disk_space_recovered"
        ]
    );
    assert!(disk_events[2]["removedBytes"].as_u64().unwrap() > 0);
    assert_eq!(disk_status(&socket)["low"], false);
    assert!(!cache_file.exists());
    assert_eq!(fs::read(result).unwrap(), b"first result");
    Ok(())
}

#[tokio::test]
async fn cancelling_the_step_held_for_reclaim_never_runs_its_command() {
    run_disk_trial(verify_cancellation).await;
}

async fn verify_cancellation(trial: LowDiskRun) -> Result<(), String> {
    let LowDiskRun {
        _files,
        result,
        fixture,
        mut session,
        ..
    } = trial;
    session.cancel_gracefully(&fixture.offer, 4).await;
    session.finish(&fixture.offer, "cancelled").await;

    let states: Vec<_> = execution_transitions(&session.observed)
        .map(|payload| &payload["workflowEvent"])
        .filter(|event| event["stepId"] == "second")
        .map(|event| event["to"].as_str().unwrap())
        .collect();
    assert_eq!(states, ["starting", "cancelling", "cancelled"]);
    assert!(!result.exists());
    Ok(())
}
