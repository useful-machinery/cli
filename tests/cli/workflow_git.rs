use std::fs;
use std::io::Write as _;
use std::net::TcpListener;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::Command;
use std::thread;

use ring::digest::{SHA256, digest};
use rustix::event::{PollFd, PollFlags, poll};
use serde_json::{Value, json};

use super::CandidateCommand;
use super::workflow_continue::read_json;
use super::workflow_run::{
    RunBundle, git, initialize_git_repository, isolated_command, result_json, result_step,
    succeeded, tree_rejection,
};

const NO_OP: &str =
    "schemaVersion: 1\nsteps:\n  work:\n    kind: cmd\n    command:\n      argv: [\"true\"]\n";

const STEP_GIT: &str = r#"set -eu
fixture_git() {
  env -i PATH="$PATH" HOME=/nonexistent LC_ALL=C \
    GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null \
    GIT_AUTHOR_DATE=2026-01-01T00:00:00Z GIT_COMMITTER_DATE=2026-01-01T00:00:00Z \
    git -c core.hooksPath=/dev/null -c core.fsmonitor=false -c commit.gpgSign=false \
    -c filter.fixture.clean= -c filter.fixture.smudge= -c filter.fixture.process= \
    -c filter.fixture.required=false "$@"
}
"#;

/// A compression level Git refuses, so a Git command that reads this setting fails.
const UNUSABLE_COMPRESSION: &str = "99";

fn capture_workflow(script: &str) -> String {
    let script = json!(format!("{STEP_GIT}{script}")).to_string();
    format!(
        r#"schemaVersion: 1
steps:
  work:
    kind: cmd
    command:
      argv: [sh, -c, {script}]
    outputs:
      changes:
        kind: git_branch
        from: workspace
exports:
  changes:
    ref: outputs.work.changes
"#
    )
}

fn run_command(bundle: &RunBundle, destination: &Path) -> Command {
    let mut args = bundle.args(destination);
    args.insert(args.len() - 1, "--json".to_owned());
    isolated_command(&args)
}

fn settlement(destination: &Path) -> Value {
    read_json(&destination.join("state.json"))["attempts"][0]["settlementSnapshot"].take()
}

fn available_settlement_value(destination: &Path) -> String {
    let snapshot = settlement(destination);
    assert_eq!(
        snapshot["algorithm"], "git_worktree_sha256_v1",
        "{snapshot}"
    );
    assert_eq!(snapshot["settledBy"], "engine", "{snapshot}");
    snapshot["value"].as_str().unwrap().to_owned()
}

#[test]
fn engine_git_keeps_capture_and_snapshot_bound_to_the_execution_root() {
    let source = capture_workflow(
        r#"printf 'changed\n' > tracked.txt
fixture_git add tracked.txt
fixture_git commit --quiet -m change
tree=$(fixture_git mktree </dev/null)
decoy=$(fixture_git commit-tree "$tree" -p HEAD^ -m decoy)
fixture_git replace HEAD "$decoy"
# Change the inode so Git has to inspect the contents to establish cleanliness.
printf 'changed\n' > replacement.txt
mv replacement.txt tracked.txt
"#,
    );
    let clean = RunBundle::new(&source);
    let isolated = RunBundle::new(&source);
    initialize_git_repository(clean.execution_root());
    let root = isolated.execution_root();
    initialize_git_repository(root);
    let baseline = git(root, &["rev-parse", "HEAD"]);

    let fixtures = isolated.initial_cwd();
    let decoy = fixtures.join("decoy");
    fs::create_dir(&decoy).unwrap();
    initialize_git_repository(&decoy);
    fs::write(decoy.join("decoy.txt"), b"different workspace\n").unwrap();
    git(&decoy, &["add", "decoy.txt"]);
    git(&decoy, &["commit", "--quiet", "-m", "decoy workspace"]);

    let hooks = fixtures.join("empty-hooks");
    fs::create_dir(&hooks).unwrap();
    git(root, &["config", "core.hooksPath", hooks.to_str().unwrap()]);
    // The monitor only leaves a marker. Git on this host runs it when a repository names it.
    let monitored = fixtures.join("monitor-ran");
    let monitor = format!("sh -c ': > \"$0\"' {}", monitored.to_str().unwrap());
    git(
        &decoy,
        &["-c", &format!("core.fsmonitor={monitor}"), "status"],
    );
    assert!(monitored.exists());
    fs::remove_file(&monitored).unwrap();
    git(root, &["config", "core.fsmonitor", &monitor]);
    let absent = fixtures.join("absent-driver");
    for key in [
        "filter.fixture.clean",
        "filter.fixture.smudge",
        "filter.fixture.process",
    ] {
        git(root, &["config", key, absent.to_str().unwrap()]);
    }
    git(root, &["config", "filter.fixture.required", "true"]);
    fs::write(
        root.join(".git/info/attributes"),
        b"tracked.txt filter=fixture\n",
    )
    .unwrap();

    let global_config = fixtures.join("gitconfig");
    git(
        root,
        &[
            "config",
            "--file",
            global_config.to_str().unwrap(),
            "core.compression",
            UNUSABLE_COMPRESSION,
        ],
    );
    let trace = fixtures.join("git-trace");
    let destination = isolated.result("isolated");
    let output = run_command(&isolated, &destination)
        .env("GIT_CONFIG_GLOBAL", &global_config)
        .env("GIT_CONFIG_COUNT", "1")
        .env("GIT_CONFIG_KEY_0", "core.compression")
        .env("GIT_CONFIG_VALUE_0", UNUSABLE_COMPRESSION)
        .env("GIT_TRACE", &trace)
        .env("GIT_DIR", decoy.join(".git"))
        .env("GIT_INDEX_FILE", decoy.join(".git/index"))
        .candidate_output()
        .unwrap();
    succeeded(&output);
    assert!(!trace.exists());
    assert!(!monitored.exists());

    let head = git(root, &["--no-replace-objects", "rev-parse", "HEAD"]);
    let tree = git(root, &["--no-replace-objects", "rev-parse", "HEAD^{tree}"]);
    assert_ne!(tree, git(root, &["rev-parse", "HEAD^{tree}"]));
    let result = result_json(&destination);
    let export = &result["exports"]["changes"];
    assert_eq!(export["state"], "available", "{export}");
    assert_eq!(export["headOid"], head.trim());
    assert_eq!(export["treeOid"], tree.trim());
    let local_run = read_json(&destination.join("local-run.json"));
    assert_eq!(local_run["gitBaseline"]["commitOid"], baseline.trim());

    let clean_destination = clean.result("clean");
    succeeded(
        &run_command(&clean, &clean_destination)
            .candidate_output()
            .unwrap(),
    );
    assert_eq!(
        available_settlement_value(&destination),
        available_settlement_value(&clean_destination)
    );
}

#[test]
fn settlement_does_not_fetch_a_missing_sparse_index_tree() {
    let bundle = RunBundle::new(NO_OP);
    let root = bundle.execution_root();
    initialize_git_repository(root);
    for (directory, contents) in [("sparse", b"omitted\n"), ("kept", b"present\n")] {
        fs::create_dir(root.join(directory)).unwrap();
        fs::write(root.join(directory).join("file"), contents).unwrap();
    }
    git(root, &["add", "sparse", "kept"]);
    git(root, &["commit", "--quiet", "-m", "directories"]);
    git(
        root,
        &["sparse-checkout", "init", "--cone", "--sparse-index"],
    );
    git(root, &["sparse-checkout", "set", "kept"]);
    let tree = git(root, &["rev-parse", "HEAD:sparse"]);
    let (directory, file) = tree.trim().split_at(2);
    assert!(
        git(root, &["ls-files", "--sparse"])
            .lines()
            .any(|path| path == "sparse/")
    );
    fs::remove_file(root.join(".git/objects").join(directory).join(file)).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let remote = format!("http://{}/repository.git", listener.local_addr().unwrap());
    git(root, &["config", "extensions.partialClone", "origin"]);
    git(root, &["config", "remote.origin.promisor", "true"]);
    git(root, &["config", "remote.origin.url", &remote]);
    git(root, &["config", "http.proxy", ""]);

    // Answer an unexpected connection so a regression fails without waiting on Git's timeout.
    let (finished, running) = UnixStream::pair().unwrap();
    let peer = thread::spawn(move || {
        let mut sockets = [
            PollFd::new(&listener, PollFlags::IN),
            PollFd::new(&running, PollFlags::IN),
        ];
        let mut connections = 0;
        loop {
            poll(&mut sockets, None).unwrap();
            if sockets[0].revents().contains(PollFlags::IN) {
                let (mut stream, _) = listener.accept().unwrap();
                connections += 1;
                let _ = stream.write_all(
                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
            }
            if !sockets[1].revents().is_empty() {
                return connections;
            }
        }
    });
    let destination = bundle.result("sparse-index");
    let output = run_command(&bundle, &destination).candidate_output();
    drop(finished);
    assert_eq!(peer.join().unwrap(), 0, "connected to the promisor remote");
    succeeded(&output.unwrap());
    available_settlement_value(&destination);
}

fn commit_gitlink(root: &Path) {
    let oid = git(root, &["rev-parse", "HEAD"]);
    let entry = format!("160000,{},submodule", oid.trim());
    git(root, &["update-index", "--add", "--cacheinfo", &entry]);
    fs::create_dir(root.join("submodule")).unwrap();
    git(root, &["commit", "--quiet", "-m", "gitlink"]);
}

#[test]
fn capture_and_admission_refusals_name_their_code() {
    for code in [
        "git_object_format_unsupported",
        "git_context_execution_root_mismatch",
    ] {
        let bundle = RunBundle::new(&capture_workflow("touch started"));
        let root = bundle.execution_root();
        if code == "git_object_format_unsupported" {
            git(root, &["init", "--quiet", "--object-format=sha256"]);
            git(
                root,
                &[
                    "-c",
                    "user.name=Test",
                    "-c",
                    "user.email=test@example.invalid",
                    "commit",
                    "--quiet",
                    "--allow-empty",
                    "-m",
                    "baseline",
                ],
            );
        } else {
            initialize_git_repository(root);
            commit_gitlink(root);
        }
        let destination = bundle.result("admission");
        let output = run_command(&bundle, &destination)
            .candidate_output()
            .unwrap();
        let refusal = tree_rejection(&output);
        assert_eq!(refusal["phase"], "admission", "{refusal}");
        assert_eq!(refusal["diagnostics"][0]["code"], code, "{refusal}");
        assert!(!root.join("started").exists());
        assert!(!destination.exists());
    }

    for (mutation, code) in [
        ("touch untracked", "git_workspace_dirty"),
        (
            "printf staged > tracked.txt\nfixture_git add tracked.txt",
            "git_workspace_dirty",
        ),
        (
            "fixture_git checkout --quiet --orphan unrelated\nfixture_git commit --quiet -m unrelated",
            "git_baseline_not_ancestor",
        ),
        (
            r#"oid=$(fixture_git rev-parse HEAD)
fixture_git update-index --add --cacheinfo "160000,$oid,submodule"
mkdir submodule
fixture_git commit --quiet -m gitlink"#,
            "git_workspace_changed",
        ),
    ] {
        let source = capture_workflow(&format!(
            "{mutation}\nfixture_git show-ref --head > .git/refs-after-step\n"
        ));
        let bundle = RunBundle::new(&source);
        let root = bundle.execution_root();
        initialize_git_repository(root);
        let destination = bundle.result("capture");
        let output = run_command(&bundle, &destination)
            .candidate_output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        let terminal: Value = serde_json::from_slice(&output.stdout).unwrap();
        let step = result_step(&terminal, "work");
        assert_eq!(step["detail"]["phase"], "output_capture", "{step}");
        assert_eq!(step["detail"]["code"], code, "{step}");
        assert_eq!(
            fs::read_dir(destination.join("attempts/000001/result/exports"))
                .unwrap()
                .count(),
            0,
            "{code}"
        );
        assert_eq!(
            git(root, &["show-ref", "--head"]),
            fs::read_to_string(root.join(".git/refs-after-step")).unwrap(),
            "{code}"
        );
    }
}

#[test]
fn the_settlement_snapshot_has_its_known_answer_and_typed_absences() {
    let bundle = RunBundle::new(NO_OP);
    git(bundle.execution_root(), &["init", "--quiet"]);
    let destination = bundle.result("empty");
    succeeded(
        &run_command(&bundle, &destination)
            .candidate_output()
            .unwrap(),
    );
    let expected: String = digest(
        &SHA256,
        b"scherzo-workspace-snapshot\0git_worktree_sha256_v1\0",
    )
    .as_ref()
    .iter()
    .map(|byte| format!("{byte:02x}"))
    .collect();
    assert_eq!(available_settlement_value(&destination), expected);

    for reason in ["gitlink", "not_work_tree"] {
        let bundle = RunBundle::new(NO_OP);
        if reason == "gitlink" {
            initialize_git_repository(bundle.execution_root());
            commit_gitlink(bundle.execution_root());
        }
        let destination = bundle.result(reason);
        succeeded(
            &run_command(&bundle, &destination)
                .candidate_output()
                .unwrap(),
        );
        let snapshot = settlement(&destination);
        assert_eq!(snapshot["unavailable"], reason, "{snapshot}");
        assert_eq!(snapshot["settledBy"], "engine", "{snapshot}");
        assert!(snapshot.get("value").is_none(), "{snapshot}");
    }

    let bundle = RunBundle::new(
        "schemaVersion: 1\nsteps:\n  work:\n    kind: cmd\n    command:\n      argv: [rm, -r, tracked]\n",
    );
    let root = bundle.execution_root();
    git(root, &["init", "--quiet"]);
    fs::create_dir(root.join("tracked")).unwrap();
    fs::write(root.join("tracked/file"), b"baseline\n").unwrap();
    git(root, &["add", "tracked/file"]);
    git(
        root,
        &[
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.invalid",
            "commit",
            "--quiet",
            "-m",
            "baseline",
        ],
    );
    let destination = bundle.result("deleted-parent");
    succeeded(
        &run_command(&bundle, &destination)
            .candidate_output()
            .unwrap(),
    );
    assert!(!root.join("tracked").exists());
    available_settlement_value(&destination);
}
