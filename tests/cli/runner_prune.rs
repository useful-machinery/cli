use super::*;

use std::fs::{File, FileTimes};
use std::os::unix::fs::{MetadataExt as _, symlink};
use std::path::PathBuf;

use serde_json::{Value, json};

use super::assignment::{AssignmentFixture, AssignmentSession, Source, complete_records};
use super::runner_agent_login::ScriptedControlSocket;
use super::runner_enrollment::{ServeProcess, StandardInput, serve_command};
use super::runner_status::{ServeStatusFixture, write_status_config};
use super::runner_work_root::{
    ATTEMPT, OWNER, assignment_directory, private_directory, private_record, update_config,
};
use super::workflow_run::git;

/// The `prune` request for the kept-run bounds, the one `--yes` alone sends.
const PRUNE_BOUNDS_REQUEST: &[u8] =
    b"{\"schemaVersion\":1,\"operation\":\"prune\",\"all\":false}\n";
const BUSY_RESPONSE: &[u8] =
    b"{\"schemaVersion\":1,\"outcome\":\"error\",\"error\":\"runner_busy\"}\n";
pub(super) const INVALID_REQUEST_RESPONSE: &[u8] =
    b"{\"schemaVersion\":1,\"outcome\":\"error\",\"error\":\"invalid_request\"}\n";

/// The bytes of the valid control-socket fixture `name`.
fn fixture(name: &str) -> Vec<u8> {
    fs::read(
        crate::fixture_root()
            .join("tests/fixtures/runner-control/v1/valid")
            .join(name),
    )
    .unwrap()
}

/// The member `member` of the fixture `name`'s answer.
fn fixture_member(name: &str, member: &str) -> serde_json::Value {
    let answer: serde_json::Value = serde_json::from_slice(&fixture(name)).unwrap();
    answer[member].clone()
}

/// Runs `useful runner prune --config PATH` and `extra` against a fake control socket that
/// answers `response` to one request, and returns the command's output with the request
/// the socket received.
fn prune_against(response: Vec<u8>, extra: &[&str]) -> (Output, Vec<u8>) {
    let directory = private_credential_directory();
    let runtime = tempfile::tempdir_in("/tmp").unwrap();
    let socket_path = runtime.path().join("runner.sock");
    let socket = ScriptedControlSocket::answering(&socket_path, response);
    let config = write_status_config(&directory, &socket_path);
    let mut args = vec!["runner", "prune", "--config", &config];
    args.extend_from_slice(extra);
    let output = run_with_env(
        &args,
        &[(
            "USEFUL_API_URL",
            "https://cloud-prune-must-not-be-read.example",
        )],
    );
    (output, socket.request())
}

fn json_document(output: &Output) -> serde_json::Value {
    serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|error| panic!("{error}: {}", String::from_utf8_lossy(&output.stdout)))
}

#[test]
fn prune_asks_kept_without_yes_and_prune_with_it_for_the_scope_all_gives() {
    let kept = fixture("kept-idle-response.json");
    let pruned = fixture("pruned-incomplete-response.json");
    for (extra, response, expected) in [
        (&[][..], &kept, fixture("kept-request.json")),
        (&["--all"][..], &kept, fixture("kept-all-request.json")),
        (&["--yes"][..], &pruned, PRUNE_BOUNDS_REQUEST.to_vec()),
        (
            &["--all", "--yes"][..],
            &pruned,
            fixture("prune-request.json"),
        ),
    ] {
        let (_, request) = prune_against(response.clone(), extra);
        assert_eq!(
            request,
            expected,
            "{extra:?}: {}",
            String::from_utf8_lossy(&request)
        );
    }
}

#[test]
fn prune_without_yes_prints_the_kept_report_and_exits_0() {
    let (output, _) = prune_against(fixture("kept-response.json"), &[]);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    let stdout = String::from_utf8(output.stdout).unwrap();
    let kept = fixture_member("kept-response.json", "kept");
    for workspace in kept["workspaces"].as_array().unwrap() {
        if let Some(run_id) = workspace["runId"].as_str() {
            assert!(stdout.contains(run_id), "{run_id}\n{stdout}");
        }
        for directory in workspace["directories"].as_array().unwrap() {
            let directory = directory.as_str().unwrap();
            assert!(stdout.contains(directory), "{directory}\n{stdout}");
        }
    }
    for cache in kept["buildCaches"].as_array().unwrap() {
        let path = cache["path"].as_str().unwrap();
        assert!(stdout.contains(path), "{path}\n{stdout}");
    }

    let (output, _) = prune_against(fixture("kept-response.json"), &["--json"]);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let document = json_document(&output);
    assert_eq!(document["schemaVersion"], 1);
    assert_eq!(document["outcome"], "kept");
    assert_eq!(document["kept"], kept);
}

/// `pruned-response.json` with its failed directory removed instead, so that nothing
/// failed and the pass finished.
fn clean_pruned_response() -> serde_json::Value {
    let mut answer: serde_json::Value =
        serde_json::from_slice(&fixture("pruned-response.json")).unwrap();
    answer["pruned"]["directories"][1]["result"] = "removed".into();
    answer["pruned"]["failedDirectories"] = 0.into();
    answer
}

pub(super) fn answer_bytes(answer: &serde_json::Value) -> Vec<u8> {
    let mut bytes = serde_json::to_vec(answer).unwrap();
    bytes.push(b'\n');
    bytes
}

#[test]
fn prune_with_yes_prints_the_result_and_exits_by_what_failed_and_whether_it_finished() {
    let clean = clean_pruned_response();
    let mut failed_cache = clean.clone();
    failed_cache["pruned"]["buildCaches"][0]["failedFiles"] = 2.into();
    let failed_directory: serde_json::Value =
        serde_json::from_slice(&fixture("pruned-response.json")).unwrap();
    let mut incomplete_with_failure = failed_directory.clone();
    incomplete_with_failure["pruned"]["complete"] = false.into();
    let incomplete: serde_json::Value =
        serde_json::from_slice(&fixture("pruned-incomplete-response.json")).unwrap();
    for (answer, code) in [
        (&failed_directory, 1),
        (&failed_cache, 1),
        (&incomplete_with_failure, 1),
        (&incomplete, 4),
        (&clean, 0),
    ] {
        let (output, _) = prune_against(answer_bytes(answer), &["--yes"]);
        assert_eq!(output.status.code(), Some(code), "{output:?}");
        let stdout = String::from_utf8(output.stdout).unwrap();
        for directory in answer["pruned"]["directories"].as_array().unwrap() {
            let path = directory["path"].as_str().unwrap();
            assert!(stdout.contains(path), "{path}\n{stdout}");
            if let Some(run_id) = directory["runId"].as_str() {
                assert!(stdout.contains(run_id), "{run_id}\n{stdout}");
            }
        }
        for cache in answer["pruned"]["buildCaches"].as_array().unwrap() {
            let path = cache["path"].as_str().unwrap();
            assert!(stdout.contains(path), "{path}\n{stdout}");
        }

        let (output, _) = prune_against(answer_bytes(answer), &["--yes", "--json"]);
        assert_eq!(output.status.code(), Some(code), "{output:?}");
        let document = json_document(&output);
        assert_eq!(document["schemaVersion"], 1);
        assert_eq!(document["outcome"], "pruned");
        assert_eq!(document["pruned"], answer["pruned"]);
    }
}

#[test]
fn prune_refused_runner_busy_exits_4_having_printed_no_result() {
    for extra in [&["--yes"][..], &["--yes", "--json"][..]] {
        let (output, request) = prune_against(BUSY_RESPONSE.to_vec(), extra);
        assert_eq!(request, PRUNE_BOUNDS_REQUEST);
        assert_eq!(output.status.code(), Some(4), "{output:?}");
        assert!(output.stdout.is_empty(), "{output:?}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("runner_busy"), "{stderr}");
    }
}

#[test]
fn prune_against_an_earlier_runner_exits_1_naming_useful_runner_serve() {
    for extra in [&[][..], &["--yes"][..], &["--json"][..]] {
        let (output, _) = prune_against(INVALID_REQUEST_RESPONSE.to_vec(), extra);
        assert_eq!(output.status.code(), Some(1), "{extra:?}: {output:?}");
        assert!(output.stdout.is_empty(), "{output:?}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("useful runner serve"), "{stderr}");
    }
}

#[test]
fn prune_with_no_live_runner_exits_4() {
    let directory = private_credential_directory();
    let runtime = tempfile::tempdir_in("/tmp").unwrap();
    let config = write_status_config(&directory, &runtime.path().join("runner.sock"));
    for extra in [&[][..], &["--all", "--yes"][..]] {
        let mut args = vec!["runner", "prune", "--config", &config];
        args.extend_from_slice(extra);
        let output = run(&args);
        assert_eq!(output.status.code(), Some(4), "{output:?}");
        assert!(output.stdout.is_empty(), "{output:?}");
        assert!(!output.stderr.is_empty(), "{output:?}");
    }
}

/// The names of the entries of `directory`, sorted.
fn entries(directory: &Path) -> Vec<String> {
    let mut names = fs::read_dir(directory)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect::<Vec<_>>();
    names.sort();
    names
}

#[test]
fn live_prune_reports_default_and_configured_kept_run_bounds() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = format!("ws://{}/v1/runner/connect", listener.local_addr().unwrap());
    let empty_path = tempfile::tempdir().unwrap();
    let fixture = ServeStatusFixture::new(&endpoint);
    let configured = serde_json::json!({"maximumAgeDays": 3, "maximumTotalBytes": 8192});
    let defaults =
        serde_json::json!({"maximumAgeDays": 14, "maximumTotalBytes": 53_687_091_200_u64});
    for (settings, expected) in [(None, &defaults), (Some(&configured), &configured)] {
        if let Some(settings) = settings {
            let mut config: serde_json::Value =
                serde_json::from_slice(&fs::read(&fixture.config).unwrap()).unwrap();
            config["keptRuns"] = settings.clone();
            fs::write(&fixture.config, serde_json::to_vec(&config).unwrap()).unwrap();
        }
        let mut command = serve_command(&["--config", &fixture.config]);
        command.env("PATH", empty_path.path());
        let serve = ServeProcess::start(command, StandardInput::Null);
        let report = poll_until(
            "the kept report of the live runner",
            || run(&["runner", "prune", "--config", &fixture.config, "--json"]),
            |output| output.status.code() != Some(4),
        );
        let (status, stderr) = serve.terminate();

        assert_eq!(status.code(), Some(0), "{stderr}");
        assert_eq!(report.status.code(), Some(0), "{report:?}\n{stderr}");
        let report = json_document(&report);
        assert_eq!(report["outcome"], "kept");
        assert_eq!(&report["kept"]["keptRuns"], expected, "{report}");
    }
}

// SC-RUNNERDISK-2: a live runner reports its build cache measured with nothing due, and
// an operator's `--all --yes` empties it but for its `CACHEDIR.TAG`, after which another
// removes nothing.
#[test]
fn prune_reports_and_empties_a_live_runners_build_cache() {
    // Cloud accepts the connection and never answers it; the control socket serves
    // without it.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = format!("ws://{}/v1/runner/connect", listener.local_addr().unwrap());
    let cache_root = tempfile::tempdir().unwrap();
    let cache: PathBuf = cache_root.path().join("cargo-target");
    fs::create_dir(&cache).unwrap();
    fs::write(
        cache.join("CACHEDIR.TAG"),
        "Signature: 8a477f597d28d172789f06886806bc55\n",
    )
    .unwrap();
    const FILES: [&str; 3] = ["a.rlib", "b.rlib", "c.rmeta"];
    for name in FILES {
        fs::write(cache.join(name), vec![b'x'; 4096]).unwrap();
    }
    let fixture = ServeStatusFixture::with_build_cache(&endpoint, &cache, 1_073_741_824);
    let home = tempfile::tempdir().unwrap();
    let empty_path = tempfile::tempdir().unwrap();
    let mut command = Command::new(crate::executable());
    command
        .args(["runner", "serve", "--config", &fixture.config])
        .env("OTEL_SDK_DISABLED", "true")
        .env("PATH", empty_path.path())
        .env("HOME", home.path());
    let serve = ServeProcess::start(command, StandardInput::Null);

    let report = poll_until(
        "the kept report of the live runner",
        || run(&["runner", "prune", "--config", &fixture.config, "--json"]),
        |output| output.status.code() != Some(4),
    );
    let pruned = run(&[
        "runner",
        "prune",
        "--config",
        &fixture.config,
        "--all",
        "--yes",
        "--json",
    ]);
    let after_prune = entries(&cache);
    let again = run(&[
        "runner",
        "prune",
        "--config",
        &fixture.config,
        "--all",
        "--yes",
        "--json",
    ]);
    let serve_stderr = serve.stop();
    drop(listener);

    assert_eq!(report.status.code(), Some(0), "{report:?}\n{serve_stderr}");
    let report = json_document(&report);
    assert_eq!(report["outcome"], "kept");
    let caches = report["kept"]["buildCaches"].as_array().unwrap();
    assert_eq!(caches.len(), 1, "{report}");
    assert_eq!(caches[0]["path"], cache.to_str().unwrap());
    assert_eq!(caches[0]["state"], "measured");
    assert_eq!(caches[0]["dueBytes"], 0);

    assert_eq!(pruned.status.code(), Some(0), "{pruned:?}\n{serve_stderr}");
    let pruned = json_document(&pruned);
    assert_eq!(pruned["outcome"], "pruned");
    assert_eq!(pruned["pruned"]["complete"], true);
    let caches = pruned["pruned"]["buildCaches"].as_array().unwrap();
    assert_eq!(caches.len(), 1, "{pruned}");
    assert_eq!(caches[0]["removedFiles"], FILES.len());
    assert_eq!(after_prune, ["CACHEDIR.TAG"]);

    assert_eq!(again.status.code(), Some(0), "{again:?}\n{serve_stderr}");
    let again = json_document(&again);
    assert_eq!(again["outcome"], "pruned");
    assert_eq!(again["pruned"]["removedBytes"], 0);
    assert!(
        again["pruned"]["buildCaches"]
            .as_array()
            .unwrap()
            .iter()
            .all(|cache| cache["removedFiles"] == 0),
        "{again}"
    );
    assert_eq!(entries(&cache), ["CACHEDIR.TAG"]);
}

pub(super) fn prune(config: &str, flags: &[&str]) -> serde_json::Value {
    let mut args = vec!["runner", "prune", "--config", config];
    args.extend_from_slice(flags);
    let output = run(&args);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    json_document(&output)
}

#[tokio::test]
async fn keeps_a_failed_runs_git_state_and_prunes_it_at_the_operators_request() {
    let fixture = AssignmentFixture::with_command_step(
        false,
        Source::Available,
        r#"
        set -e
        printf committed > tracked-output.txt
        git add tracked-output.txt
        git -c commit.gpgsign=false -c user.name=Fixture -c user.email=fixture@example.test commit --quiet -m 'retained fixture'
        printf dirty > tracked-output.txt
        printf '*.cache\n' > .gitignore
        printf untracked > untracked.txt
        printf ignored > ignored.cache
        mkdir build
        printf build-output > build/result
        exit 23
    "#,
    );
    let mut session = fixture.connect(None).await;
    session.start(&fixture.offer).await;
    session.finish(&fixture.offer, "failed").await;
    session.wait_for_idle().await;
    let directory = assignment_directory(&session, &fixture.offer);
    let workspace = directory.join("workspace");
    for (path, contents) in [
        ("tracked-output.txt", "dirty"),
        ("untracked.txt", "untracked"),
        ("ignored.cache", "ignored"),
        ("build/result", "build-output"),
    ] {
        assert_eq!(fs::read_to_string(workspace.join(path)).unwrap(), contents);
    }
    assert_eq!(
        git(&workspace, &["log", "-1", "--format=%s"]).trim_end(),
        "retained fixture"
    );
    assert_eq!(
        git(&workspace, &["check-ignore", "ignored.cache"]).trim_end(),
        "ignored.cache"
    );

    let report = prune(session.config_path(), &["--json"]);
    let [kept] = report["kept"]["workspaces"].as_array().unwrap().as_slice() else {
        panic!("expected one kept run: {report}");
    };
    let payload = &fixture.offer["payload"];
    assert_eq!(kept["reason"], "failed");
    for field in ["runId", "assignmentId", "attemptId"] {
        assert_eq!(kept[field], payload[field], "{kept}");
    }
    assert_eq!(kept["directories"], json!([directory]));
    assert_eq!(kept["state"], "kept");
    assert!(kept.get("bound").is_none(), "{kept}");
    assert!(kept["ageSeconds"].as_u64().is_some(), "{kept}");
    assert!(
        kept["bytes"].as_u64().is_some_and(|bytes| bytes > 0),
        "{kept}"
    );

    let report = prune(session.config_path(), &["--all", "--json"]);
    let due = &report["kept"]["workspaces"][0];
    assert_eq!(due["directories"], kept["directories"]);
    assert_eq!(due["state"], "due");
    assert_eq!(due["bound"], "operator");
    assert_eq!(report["kept"]["dueBytes"], due["bytes"]);
    assert!(directory.is_dir());

    let report = prune(session.config_path(), &["--all", "--yes", "--json"]);
    let [removed] = report["pruned"]["directories"]
        .as_array()
        .unwrap()
        .as_slice()
    else {
        panic!("expected one pruned directory: {report}");
    };
    assert_eq!(removed["bound"], "operator");
    assert_eq!(removed["result"], "removed");
    assert_eq!(removed["path"], directory.to_str().unwrap());
    assert!(!directory.exists());
    assert_pruned(session.log_path().as_path(), &directory, "operator");
}

pub(super) fn assert_pruned(log: &Path, directory: &Path, bound: &str) {
    let path = directory.to_str().unwrap();
    poll_until(
        &format!("a workspace prune record for {directory:?} by {bound}"),
        || {
            let bytes = fs::read(log).unwrap_or_default();
            complete_records(&bytes).any(|record| {
                record["event.name"] == "runner.workspace_pruned"
                    && record["um.workspace.path"] == path
                    && record["um.workspace.prune_bound"] == bound
            })
        },
        |found| *found,
    );
}

pub(super) fn kept_boot(work_root: &Path, number: u64) -> PathBuf {
    let boot = work_root.join(format!("rbt_{number:026}"));
    private_directory(&boot);
    private_record(&boot.join(OWNER), b"useful-runner-serve/boot-root/v1\n");
    boot
}

pub(super) fn kept_assignment(
    boot: &Path,
    number: u64,
    run: u64,
    parent: Option<&Path>,
    age_days: u64,
) -> PathBuf {
    let assignment_id = format!("asn_{number:026}");
    let directory = boot.join(&assignment_id);
    private_directory(&directory);
    private_record(
        &directory.join(OWNER),
        b"useful-runner-serve/assignment-root/v1\n",
    );
    private_record(
        &directory.join(ATTEMPT),
        format!(
            "useful-runner-serve/attempt/v1\nassignment-id={assignment_id}\nrun-id=run_{run:026}\nattempt-id=atm_{number:026}\ndisposition=failed\n",
        ),
    );
    if let Some(parent) = parent {
        private_record(
            &directory.join(".useful-runner-serve-retained-parent-v1"),
            parent.file_name().unwrap().as_encoded_bytes(),
        );
    } else {
        let workspace = directory.join("workspace");
        private_directory(&workspace);
        fs::write(workspace.join("output"), b"failed run output").unwrap();
    }
    backdate(&directory, age_days);
    directory
}

pub(super) fn backdate(path: &Path, age_days: u64) {
    set_file_ages(path, age_days, age_days);
}

// The live runner uses wall-clock time for directory age and cache recency.
#[expect(
    clippy::disallowed_methods,
    reason = "the external runner ages filesystem timestamps against wall time"
)]
fn set_file_ages(path: &Path, accessed_days_ago: u64, modified_days_ago: u64) {
    let now = std::time::SystemTime::now();
    let times = FileTimes::new()
        .set_accessed(now - Duration::from_secs(accessed_days_ago * 86_400))
        .set_modified(now - Duration::from_secs(modified_days_ago * 86_400));
    File::open(path).unwrap().set_times(times).unwrap();
}

#[tokio::test]
async fn restart_ages_out_a_whole_chain_and_leaves_unowned_and_interrupted_paths_alone() {
    let mut session = AssignmentSession::connect(None, None, |_, _| None, &[]).await;
    let work = session.work_root();
    let old = kept_boot(&work, 11);
    let anchor = kept_assignment(&old, 11, 11, None, 22);
    let successor = kept_assignment(&old, 12, 11, Some(&anchor), 15);
    let recent = kept_boot(&work, 13);
    let within_bound = kept_assignment(&recent, 13, 13, None, 3);
    let interrupted = kept_boot(&work, 14);
    let protected = kept_assignment(&interrupted, 14, 14, None, 22);
    let cleanup_record = work.join(".useful-runner-serve-cleanup-v1-planted");
    let relative = protected.strip_prefix(&work).unwrap();
    let cleanup = format!(
        "useful-runner-serve/cleanup-authority/v1\npath={}\n",
        relative.display()
    );
    private_record(&cleanup_record, &cleanup);
    let operator_file = work.join("operator-file");
    fs::write(&operator_file, b"operator data").unwrap();
    let linked_assignment = recent.join("asn_00000000000000000000000015");
    symlink(&protected, &linked_assignment).unwrap();
    let unmarked = recent.join("asn_00000000000000000000000016");
    private_directory(&unmarked);
    let unmarked_data = unmarked.join("data");
    fs::write(&unmarked_data, b"unmarked assignment data").unwrap();
    backdate(&unmarked, 22);

    session.restart().await;
    let report = prune(session.config_path(), &["--json"]);
    assert!(!old.exists(), "{report}");
    assert_pruned(&session.log_path(), &anchor, "age");
    assert_pruned(&session.log_path(), &successor, "age");
    assert!(within_bound.is_dir());
    assert!(protected.is_dir());
    assert_eq!(fs::read(&operator_file).unwrap(), b"operator data");
    assert_eq!(fs::read_link(&linked_assignment).unwrap(), protected);
    assert_eq!(
        fs::read(&unmarked_data).unwrap(),
        b"unmarked assignment data"
    );
    assert_eq!(fs::read_to_string(&cleanup_record).unwrap(), cleanup);
    assert_eq!(
        report["kept"]["workspaces"][0]["directories"],
        json!([within_bound])
    );
    assert_eq!(report["kept"]["workspaces"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn restart_under_a_one_byte_bound_prunes_the_oldest_and_spares_the_newest() {
    let mut session = AssignmentSession::connect(None, None, |_, _| None, &[]).await;
    let boot = kept_boot(&session.work_root(), 21);
    let older = kept_assignment(&boot, 21, 21, None, 3);
    let newest = kept_assignment(&boot, 22, 22, None, 2);
    update_config(session.config_path(), |config| {
        config["keptRuns"] = json!({"maximumTotalBytes": 1})
    });

    session.restart().await;
    let report = prune(session.config_path(), &["--json"]);
    assert!(!older.exists(), "{report}");
    assert_pruned(&session.log_path(), &older, "total_size");
    assert!(newest.is_dir());
    assert_eq!(
        report["kept"]["workspaces"][0]["directories"],
        json!([newest])
    );
}

pub(super) fn cache_file(cache: &Path, name: &str, age_days: u64) -> u64 {
    let file = cache.join(name);
    fs::write(&file, vec![b'x'; 65_536]).unwrap();
    backdate(&file, age_days);
    allocated_bytes(&file)
}

fn allocated_bytes(path: &Path) -> u64 {
    fs::symlink_metadata(path).unwrap().blocks() * 512
}

fn configure_caches(session: &AssignmentSession, caches: &[(&Path, u64)]) {
    update_config(session.config_path(), |config| {
        config["buildCaches"] = Value::Array(
            caches
                .iter()
                .map(|(path, maximum)| json!({"path": path, "maximumBytes": maximum}))
                .collect(),
        );
    });
}

fn cache_eviction(session: &AssignmentSession, cache: &Path) -> Value {
    let log = session.log_path();
    let evictions = poll_until(
        "a build cache eviction record",
        || {
            let bytes = fs::read(&log).unwrap_or_default();
            complete_records(&bytes)
                .filter(|record| record["event.name"] == "runner.build_cache_evicted")
                .collect::<Vec<_>>()
        },
        |records| !records.is_empty(),
    );
    let [evicted] = evictions.as_slice() else {
        panic!("expected one eviction: {evictions:?}");
    };
    assert_eq!(evicted["um.build_cache.path"], cache.to_str().unwrap());
    evicted.clone()
}

#[tokio::test]
async fn restart_evicts_cache_files_by_recency_and_reports_each_cache_state() {
    let mut session = AssignmentSession::connect(None, None, |_, _| None, &[]).await;
    let root = tempfile::tempdir().unwrap();
    let cache = root.path().join("cache");
    private_directory(&cache);
    fs::write(cache.join("CACHEDIR.TAG"), b"cache marker").unwrap();
    let allocated = cache_file(&cache, "oldest", 4);
    cache_file(&cache, "older", 3);
    cache_file(&cache, "newer", 2);
    cache_file(&cache, "newest", 1);
    cache_file(&cache, "read-lately", 5);
    set_file_ages(&cache.join("read-lately"), 0, 5);
    let maximum = 4 * allocated + allocated_bytes(&cache.join("CACHEDIR.TAG"));

    let target = root.path().join("target");
    private_directory(&target);
    cache_file(&target, "outside", 4);
    let link = root.path().join("link");
    symlink(&target, &link).unwrap();
    let missing = root.path().join("missing");
    let unreadable = root.path().join("unreadable");
    private_directory(&unreadable);
    fs::set_permissions(&unreadable, Permissions::from_mode(0o000)).unwrap();
    let alias = root.path().join("alias");
    let work = session.work_root();
    symlink(work.parent().unwrap(), &alias).unwrap();
    let protected = alias.join(work.file_name().unwrap());
    configure_caches(
        &session,
        &[
            (&cache, maximum),
            (&missing, 1),
            (&link, 1),
            (&unreadable, 1),
            (&protected, 1),
        ],
    );

    session.restart().await;
    let report = prune(session.config_path(), &["--json"]);
    fs::set_permissions(&unreadable, Permissions::from_mode(0o700)).unwrap();
    assert_eq!(
        entries(&cache),
        ["CACHEDIR.TAG", "newer", "newest", "read-lately"]
    );
    assert_eq!(entries(&target), ["outside"]);
    assert_eq!(fs::read_link(&link).unwrap(), target);
    assert!(!missing.exists());
    let evicted = cache_eviction(&session, &cache);
    assert_eq!(evicted["um.build_cache.removed_files"], 2);
    assert!(evicted["um.build_cache.remaining_bytes"].as_u64().unwrap() <= maximum * 9 / 10);

    let caches = report["kept"]["buildCaches"].as_array().unwrap();
    assert_eq!(caches.len(), 5, "{report}");
    assert_eq!(caches[0]["path"], cache.to_str().unwrap());
    assert_eq!(caches[0]["state"], "measured");
    assert_eq!(caches[0]["dueBytes"], 0);
    for (index, path, state) in [
        (1, &missing, "missing"),
        (2, &link, "not_a_directory"),
        (4, &protected, "protected"),
    ] {
        assert_eq!(caches[index]["path"], path.to_str().unwrap());
        assert_eq!(caches[index]["state"], state, "{report}");
        assert!(caches[index].get("dueBytes").is_none(), "{report}");
    }
    // An effective root can open a mode-000 directory.
    if !rustix::process::geteuid().is_root() {
        assert_eq!(caches[3]["path"], unreadable.to_str().unwrap());
        assert_eq!(caches[3]["state"], "unreadable");
        assert!(caches[3].get("dueBytes").is_none(), "{report}");
    }
}

#[tokio::test]
async fn restart_evicts_the_evict_first_directories_before_older_files() {
    let mut session = AssignmentSession::connect(None, None, |_, _| None, &[]).await;
    let cache = tempfile::tempdir().unwrap();
    let cache = cache.path();
    let debug = cache.join("debug");
    let incremental = debug.join("incremental");
    private_directory(&debug);
    private_directory(&incremental);
    let tag = cache.join("CACHEDIR.TAG");
    fs::write(&tag, b"cache marker").unwrap();
    let oldest = cache_file(cache, "oldest", 4);
    let older = cache_file(cache, "older", 3);
    let first_older = cache_file(&incremental, "a", 2);
    let first_newer = cache_file(&incremental, "b", 1);

    let outside = tempfile::tempdir().unwrap();
    let held = outside.path().join("held");
    fs::write(&held, b"outside cache data").unwrap();
    backdate(&held, 5);
    let linked = cache.join("linked");
    symlink(outside.path(), &linked).unwrap();

    let tag_and_survivors = allocated_bytes(&tag) + older + allocated_bytes(&linked);
    let directories = allocated_bytes(&debug) + allocated_bytes(&incremental);
    let after_first_files = tag_and_survivors + directories + oldest;
    let target = after_first_files - oldest / 2;
    let maximum = (target * 10).div_ceil(9);
    assert!(tag_and_survivors + directories < target && target < after_first_files);
    assert!(after_first_files + first_older + first_newer > maximum);
    update_config(session.config_path(), |config| {
        config["buildCaches"] = json!([{
            "path": cache,
            "maximumBytes": maximum,
            "evictFirst": ["debug/incremental", "linked", "missing"],
        }]);
    });

    session.restart().await;

    // The startup pass runs on its own task, so its record is what says it is done.
    let evicted = cache_eviction(&session, cache);
    assert_eq!(entries(cache), ["CACHEDIR.TAG", "linked", "older"]);
    assert_eq!(fs::read(&held).unwrap(), b"outside cache data");
    assert_eq!(fs::read_link(&linked).unwrap(), outside.path());
    assert_eq!(evicted["um.build_cache.removed_files"], 3);
    assert_eq!(evicted["um.build_cache.failed_files"], 0);
}

#[tokio::test]
async fn restart_evicts_a_cache_symlink_without_charging_or_removing_its_target() {
    let mut session = AssignmentSession::connect(None, None, |_, _| None, &[]).await;
    let cache = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let target = outside.path().join("large");
    let contents = vec![b'x'; 4 * 1024 * 1024];
    fs::write(&target, &contents).unwrap();
    let linked = cache.path().join("linked");
    symlink(&target, &linked).unwrap();
    let link_bytes = allocated_bytes(&linked);
    // The marker keeps the cache over its bound even on filesystems with inline symlinks.
    let tag_bytes = cache_file(cache.path(), "CACHEDIR.TAG", 1);
    configure_caches(&session, &[(cache.path(), 1)]);

    session.restart().await;

    let evicted = cache_eviction(&session, cache.path());
    assert_eq!(entries(cache.path()), ["CACHEDIR.TAG"]);
    assert_eq!(fs::read(&target).unwrap(), contents);
    assert_eq!(evicted["um.build_cache.removed_files"], 1);
    assert_eq!(evicted["um.build_cache.removed_bytes"], link_bytes);
    assert_eq!(evicted["um.build_cache.remaining_bytes"], tag_bytes);
    assert_eq!(evicted["um.build_cache.failed_files"], 0);
}

#[tokio::test]
async fn restart_counts_a_hard_link_once_and_evicts_both_names() {
    let mut session = AssignmentSession::connect(None, None, |_, _| None, &[]).await;
    let cache = tempfile::tempdir().unwrap();
    let bytes = cache_file(cache.path(), "original", 1);
    fs::hard_link(cache.path().join("original"), cache.path().join("alias")).unwrap();
    configure_caches(&session, &[(cache.path(), 1)]);

    session.restart().await;

    let evicted = cache_eviction(&session, cache.path());
    assert!(entries(cache.path()).is_empty());
    assert_eq!(evicted["um.build_cache.removed_files"], 1);
    assert_eq!(evicted["um.build_cache.removed_bytes"], bytes);
    assert_eq!(evicted["um.build_cache.remaining_bytes"], 0);
    assert_eq!(evicted["um.build_cache.failed_files"], 0);
}

#[tokio::test]
async fn restart_reports_an_unremovable_cache_file_and_evicts_the_next_oldest() {
    if rustix::process::geteuid().is_root() {
        return;
    }

    let mut session = AssignmentSession::connect(None, None, |_, _| None, &[]).await;
    let cache = tempfile::tempdir().unwrap();
    let locked = cache.path().join("locked");
    private_directory(&locked);
    let oldest = cache_file(&locked, "oldest", 4);
    let next = cache_file(cache.path(), "next", 3);
    let newer = cache_file(cache.path(), "newer", 2);
    let newest = cache_file(cache.path(), "newest", 1);
    let total = allocated_bytes(&locked) + oldest + next + newer + newest;
    let maximum = total - 1;
    assert!(total - maximum * 9 / 10 <= next);
    configure_caches(&session, &[(cache.path(), maximum)]);
    fs::set_permissions(&locked, Permissions::from_mode(0o500)).unwrap();

    session.restart().await;

    // Restoring the mode before the pass has run would let it remove `oldest`.
    let evicted = cache_eviction(&session, cache.path());
    fs::set_permissions(&locked, Permissions::from_mode(0o700)).unwrap();
    assert_eq!(entries(&locked), ["oldest"]);
    assert_eq!(entries(cache.path()), ["locked", "newer", "newest"]);
    assert_eq!(evicted["um.build_cache.failed_files"], 1);
    assert_eq!(evicted["um.build_cache.removed_files"], 1);
}

#[tokio::test]
async fn prune_reports_kept_workspace_bytes_without_double_counting_or_following_links() {
    const OUTSIDE_BYTES: usize = 4 * 1024 * 1024;

    let mut session = AssignmentSession::connect(None, None, |_, _| None, &[]).await;
    let boot = kept_boot(&session.work_root(), 21);
    let directory = kept_assignment(&boot, 21, 21, None, 1);
    let workspace = directory.join("workspace");
    let file = workspace.join("original");
    fs::write(&file, vec![b'x'; OUTSIDE_BYTES / 2]).unwrap();
    fs::hard_link(&file, workspace.join("alias")).unwrap();
    let outside = tempfile::tempdir().unwrap();
    let target = outside.path().join("large");
    fs::write(&target, vec![b'x'; OUTSIDE_BYTES]).unwrap();
    symlink(&target, workspace.join("linked")).unwrap();

    session.restart().await;
    let report = prune(session.config_path(), &["--json"]);
    let [kept] = report["kept"]["workspaces"].as_array().unwrap().as_slice() else {
        panic!("expected one kept run: {report}");
    };
    assert_eq!(kept["directories"], json!([directory]));
    let bytes = kept["bytes"].as_u64().unwrap();
    assert!(bytes >= allocated_bytes(&file), "{kept}");
    assert!(bytes < OUTSIDE_BYTES as u64, "{kept}");
}

#[tokio::test]
async fn reports_a_growing_cache_but_refuses_pruning_until_the_step_finishes() {
    let fixture = AssignmentFixture::new(true, Source::Available);
    let mut session = fixture.connect(None).await;
    let cache = tempfile::tempdir().unwrap();
    configure_caches(&session, &[(cache.path(), 1)]);
    session.restart().await;
    assert_eq!(
        prune(session.config_path(), &["--json"])["kept"]["buildCaches"][0]["dueBytes"],
        0
    );

    session.start(&fixture.offer).await;
    fixture.step_pid();
    let allocated = cache_file(cache.path(), "added-while-working", 1);
    let report = prune(session.config_path(), &["--json"]);
    assert_eq!(report["kept"]["buildCaches"][0]["state"], "measured");
    assert_eq!(report["kept"]["buildCaches"][0]["dueBytes"], allocated);
    let refused = run(&[
        "runner",
        "prune",
        "--config",
        session.config_path(),
        "--yes",
        "--json",
    ]);
    assert_eq!(refused.status.code(), Some(4), "{refused:?}");
    assert!(
        String::from_utf8_lossy(&refused.stderr).contains("runner_busy"),
        "{refused:?}"
    );
    assert!(refused.stdout.is_empty(), "{refused:?}");
    assert_eq!(entries(cache.path()), ["added-while-working"]);

    fixture.release_step();
    session.finish(&fixture.offer, "succeeded").await;
    session.wait_for_idle().await;
    poll_until(
        "cache eviction after the run finishes",
        || entries(cache.path()),
        Vec::is_empty,
    );
    assert_eq!(
        prune(session.config_path(), &["--json"])["kept"]["buildCaches"][0]["dueBytes"],
        0
    );
}
