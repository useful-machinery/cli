use super::*;

use std::collections::BTreeSet;
use std::os::unix::fs::{MetadataExt as _, symlink};
use std::path::PathBuf;

use super::assignment::{complete_records, wait_for_logged_record};
use super::runner_agent_login::{SYNC, SYNC_REQUEST, SYNCED_IN_NO_MODE, ScriptedControlSocket};
use super::runner_enrollment::{
    ACTIVATION_ID, ConnectionWitness, JOIN_KEY_ID, ServeProcess, StandardInput,
    activation_artifact, connection_bearer, enrollment_body, first_connection, future_expiry,
    join_base, join_key_artifact, join_response, join_response_body, serve_command, verifier_of,
};
use super::runner_status::{
    CONNECTED_STATUS, STATUS_REQUEST, ServeStatusFixture, enrolled_state_document,
    write_status_config_at,
};
use super::workflow_definition::schema;

const HOME: &str = "HOME";

pub(super) fn mode(path: &Path) -> u32 {
    fs::symlink_metadata(path)
        .unwrap_or_else(|error| panic!("{}: {error}", path.display()))
        .mode()
        & 0o7777
}

fn names(directory: &Path) -> BTreeSet<String> {
    fs::read_dir(directory)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect()
}

/// Asserts that `useful_home` holds the runner home's directories at `0700` and
/// its configuration at `0600`, and no enrolled state.
fn assert_layout(useful_home: &Path) {
    let runner = useful_home.join("runner");
    for directory in [useful_home.to_owned(), runner.clone(), runner.join("work")] {
        assert!(fs::symlink_metadata(&directory).unwrap().is_dir());
        assert_eq!(mode(&directory), 0o700, "{}", directory.display());
    }
    assert_eq!(mode(&runner.join("config.json")), 0o600);
    assert!(!runner.join("state.json").exists());
}

/// Asserts that `useful_home` holds the runner home `serve` initializes and
/// nothing else under `runner/`: no state, journal, lock or socket.
fn assert_initialized(useful_home: &Path) {
    assert_layout(useful_home);
    assert_eq!(
        names(&useful_home.join("runner")),
        BTreeSet::from(["config.json".to_owned(), "work".to_owned()])
    );
}

/// `useful runner serve ARGUMENTS` with an empty `PATH`, so no harness of the
/// machine running the suite is discovered, and `USEFUL_HOME` and `HOME` as given:
/// a variable given `None` is removed.
fn serve_with_homes(
    arguments: &[&str],
    useful_home: Option<&Path>,
    home: Option<&Path>,
    empty_path: &tempfile::TempDir,
) -> Command {
    let mut command = serve_command(arguments);
    command.env("PATH", empty_path.path());
    set_homes(&mut command, useful_home, home);
    command
}

/// Gives `command` `USEFUL_HOME` and `HOME` as given, removing a variable given
/// `None`.
fn set_homes(command: &mut Command, useful_home: Option<&Path>, home: Option<&Path>) {
    for (name, value) in [(USEFUL_HOME_VARIABLE, useful_home), (HOME, home)] {
        match value {
            Some(value) => command.env(name, value),
            None => command.env_remove(name),
        };
    }
}

/// A `useful` home under `/tmp`, so the control socket of its runner home fits
/// `sun_path` whatever the suite's `TMPDIR`.
struct ServeHome {
    root: tempfile::TempDir,
    empty_path: tempfile::TempDir,
}

impl ServeHome {
    fn new() -> Self {
        let root = tempfile::tempdir_in("/tmp").unwrap();
        fs::set_permissions(root.path(), Permissions::from_mode(0o700)).unwrap();
        Self {
            root,
            empty_path: tempfile::tempdir().unwrap(),
        }
    }

    fn useful_home(&self) -> PathBuf {
        self.root.path().join("useful")
    }

    fn runner(&self) -> PathBuf {
        self.useful_home().join("runner")
    }

    fn state(&self) -> PathBuf {
        self.runner().join("state.json")
    }

    /// A `development` configuration of the home's own layout, which the
    /// loopback fakes need, naming `state` as its state.
    fn write_development_config(&self, state: &Path) {
        self.write_development_config_with_minimum(state, None);
    }

    /// `write_development_config`'s configuration, naming `minimum` as its
    /// `minimumFreeDiskBytes` when one is given.
    fn write_development_config_with_minimum(&self, state: &Path, minimum: Option<u64>) {
        for directory in [
            self.useful_home(),
            self.runner(),
            self.runner().join("work"),
        ] {
            fs::create_dir_all(&directory).unwrap();
            fs::set_permissions(&directory, Permissions::from_mode(0o700)).unwrap();
        }
        let config = self.runner().join("config.json");
        let mut document = serde_json::json!({
            "schemaVersion": 1,
            "deploymentMode": "development",
            "runnerStatePath": state,
            "controlSocketPath": self.runner().join("control.sock"),
            "workRoot": self.runner().join("work")
        });
        if let Some(minimum) = minimum {
            document["minimumFreeDiskBytes"] = minimum.into();
        }
        fs::write(&config, serde_json::to_vec_pretty(&document).unwrap()).unwrap();
        fs::set_permissions(&config, Permissions::from_mode(0o600)).unwrap();
    }

    /// Enrolled state at the home's `runner/state.json` for `endpoint`,
    /// answering the bearer it connects with and the state's bytes.
    fn write_enrolled_state(&self, endpoint: &str) -> (String, Vec<u8>) {
        self.write_state(enrolled_state_document(endpoint))
    }

    /// Enrolled state as `write_enrolled_state` writes it, except that its
    /// credential came from the join key `JOIN_KEY_ID`.
    fn write_joined_state(&self, endpoint: &str) -> (String, Vec<u8>) {
        let mut state = enrolled_state_document(endpoint);
        let credential = state["currentCredential"].as_object_mut().unwrap();
        credential.remove("activationId");
        credential.insert("joinKeyId".to_owned(), JOIN_KEY_ID.into());
        self.write_state(state)
    }

    fn write_state(&self, state: serde_json::Value) -> (String, Vec<u8>) {
        let bytes = serde_json::to_vec_pretty(&state).unwrap();
        fs::write(self.state(), &bytes).unwrap();
        fs::set_permissions(self.state(), Permissions::from_mode(0o600)).unwrap();
        (bearer_of(&state), bytes)
    }

    /// A protected join key file for the Cloud at `base`, outside the home.
    fn write_join_key_file(&self, base: &str) -> PathBuf {
        let key_file = self.root.path().join("join-key.json");
        fs::write(&key_file, join_key_artifact(base, &future_expiry())).unwrap();
        fs::set_permissions(&key_file, Permissions::from_mode(0o600)).unwrap();
        key_file
    }

    fn serve(&self, arguments: &[&str]) -> ServeProcess {
        ServeProcess::start(self.serve_command(arguments), StandardInput::Null)
    }

    /// `serve` with no arguments, its standard error a pipe whose read end
    /// is already closed.
    fn serve_with_standard_error_closed(&self) -> ServeProcess {
        ServeProcess::start_with_standard_error_closed(self.serve_command(&[]), StandardInput::Null)
    }

    fn serve_command(&self, arguments: &[&str]) -> Command {
        serve_with_homes(
            arguments,
            Some(&self.useful_home()),
            Some(self.root.path()),
            &self.empty_path,
        )
    }

    fn log(&self) -> PathBuf {
        self.runner().join("logs").join("runner.log")
    }
}

fn bearer_of(state: &serde_json::Value) -> String {
    let credential = &state["currentCredential"];
    format!(
        "Bearer {}.{}",
        credential["id"].as_str().unwrap(),
        credential["secret"].as_str().unwrap()
    )
}

#[test]
fn serve_on_an_empty_home_initializes_it_and_says_the_host_is_not_enrolled() {
    let empty_path = tempfile::tempdir().unwrap();
    let custom = tempfile::tempdir().unwrap();
    let elsewhere = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    let custom_useful_home = custom.path().join("custom-useful");
    let default_useful_home = home.path().join(".useful");
    let empty = Path::new("");
    // Each case: USEFUL_HOME, HOME and the `useful` home they select.
    let cases: [(Option<&Path>, Option<&Path>, &Path); 3] = [
        (
            Some(&custom_useful_home),
            Some(elsewhere.path()),
            &custom_useful_home,
        ),
        (Some(empty), Some(home.path()), &default_useful_home),
        (None, Some(home.path()), &default_useful_home),
    ];
    for (useful_home, home_variable, selected) in cases {
        if selected.exists() {
            fs::remove_dir_all(selected).unwrap();
        }

        let output = serve_with_homes(&[], useful_home, home_variable, &empty_path)
            .candidate_output()
            .unwrap();

        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(1), "{stderr}");
        assert!(output.stdout.is_empty());
        for named in [
            "useful runner serve --join-key-file",
            "--personal",
            "--pool",
        ] {
            assert!(stderr.contains(named), "{named}: {stderr}");
        }
        assert!(!stderr.contains("useful runner enroll"), "{stderr}");
        assert_initialized(selected);
        assert!(names(elsewhere.path()).is_empty());
    }

    let working_directory = tempfile::tempdir().unwrap();
    let output = serve_with_homes(&[], None, None, &empty_path)
        .current_dir(working_directory.path())
        .candidate_output()
        .unwrap();

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{stderr}");
    for named in [USEFUL_HOME_VARIABLE, "--config"] {
        assert!(stderr.contains(named), "{named}: {stderr}");
    }
    assert!(names(working_directory.path()).is_empty());
}

#[test]
fn a_second_serve_keeps_the_initialized_homes_layout_modes_and_bytes() {
    let home = ServeHome::new();
    let first = home.serve_command(&[]).candidate_output().unwrap();
    assert_eq!(first.status.code(), Some(1), "{first:?}");
    assert_initialized(&home.useful_home());
    let work = home.runner().join("work");
    let marker = work.join("kept");
    fs::write(&marker, b"preexisting work").unwrap();
    fs::set_permissions(&marker, Permissions::from_mode(0o640)).unwrap();
    fs::set_permissions(home.useful_home(), Permissions::from_mode(0o755)).unwrap();
    fs::set_permissions(&work, Permissions::from_mode(0o750)).unwrap();

    let config = home.runner().join("config.json");
    let directories = [home.useful_home(), home.runner(), work];
    let directory_names = directories.each_ref().map(|path| names(path));
    let files = [&config, &marker];
    let file_contents = files.map(|path| fs::read(path).unwrap());

    let second = home.serve_command(&[]).candidate_output().unwrap();

    assert_eq!(second.status.code(), Some(1), "{second:?}");
    assert_eq!(
        directories.each_ref().map(|path| names(path)),
        directory_names
    );
    assert_eq!(
        directories.each_ref().map(|path| mode(path)),
        [0o755, 0o700, 0o750]
    );
    assert_eq!(files.map(|path| mode(path)), [0o600, 0o640]);
    assert_eq!(files.map(|path| fs::read(path).unwrap()), file_contents);
}

#[test]
fn serve_initializes_a_relative_useful_home_with_absolute_paths() {
    let home = ServeHome::new();
    let output = home
        .serve_command(&[])
        .current_dir(home.root.path())
        .env(USEFUL_HOME_VARIABLE, "useful")
        .candidate_output()
        .unwrap();

    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert_initialized(&home.useful_home());
    let config: serde_json::Value =
        serde_json::from_slice(&fs::read(home.runner().join("config.json")).unwrap()).unwrap();
    schema("runner-operator-config-v1.schema.json")
        .validate(&config)
        .unwrap();
    let runner = home.useful_home().canonicalize().unwrap().join("runner");
    for (key, name) in [
        ("runnerStatePath", "state.json"),
        ("controlSocketPath", "control.sock"),
        ("workRoot", "work"),
    ] {
        let path = Path::new(config[key].as_str().unwrap());
        assert!(path.is_absolute(), "{key}: {}", path.display());
        assert_eq!(path, runner.join(name), "{key}");
    }
}

#[test]
fn serve_names_an_unsafe_runner_directory_and_keeps_it_unchanged() {
    for kind in ["file", "link", "public directory"] {
        let home = ServeHome::new();
        let target = home.root.path().join("target");
        let runner = home.runner();
        fs::create_dir(home.useful_home()).unwrap();
        match kind {
            "file" => fs::write(&runner, b"existing file").unwrap(),
            "link" => {
                fs::create_dir(&target).unwrap();
                fs::set_permissions(&target, Permissions::from_mode(0o700)).unwrap();
                symlink(&target, &runner).unwrap();
            }
            _ => {
                fs::create_dir(&runner).unwrap();
                fs::set_permissions(&runner, Permissions::from_mode(0o755)).unwrap();
            }
        }
        let before = mode(&runner);

        let output = home.serve_command(&[]).candidate_output().unwrap();

        assert_eq!(output.status.code(), Some(1), "{kind}: {output:?}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains(runner.to_str().unwrap()),
            "{kind}: {stderr}"
        );
        assert!(!stderr.contains("config.json"), "{kind}: {stderr}");
        assert!(!stderr.contains("--join-key-file"), "{kind}: {stderr}");
        assert_eq!(
            names(&home.useful_home()),
            BTreeSet::from(["runner".into()])
        );
        assert_eq!(mode(&runner), before);
        match kind {
            "file" => assert_eq!(fs::read(&runner).unwrap(), b"existing file"),
            "link" => {
                assert_eq!(fs::read_link(&runner).unwrap(), target);
                assert!(names(&target).is_empty());
                assert_eq!(mode(&target), 0o700);
            }
            _ => assert!(names(&runner).is_empty()),
        }
    }
}

#[test]
fn serve_refuses_a_home_configuration_that_is_a_link_or_directory() {
    for link in [false, true] {
        let witness = ConnectionWitness::new();
        let home = ServeHome::new();
        home.write_development_config(&home.state());
        home.write_enrolled_state(&witness.url);
        let config = home.runner().join("config.json");
        let target = home.root.path().join("operator-config.json");
        let bytes = fs::read(&config).unwrap();
        fs::rename(&config, &target).unwrap();
        if link {
            symlink(&target, &config).unwrap();
        } else {
            fs::create_dir(&config).unwrap();
        }
        let before = names(&home.runner());

        let mut serve = home.serve(&[]);
        assert!(witness.next_connection(&mut serve).is_none());
        let (exit, stderr) = serve.wait_for_exit();

        assert_eq!(exit.code(), Some(1), "{stderr}");
        assert!(stderr.contains(config.to_str().unwrap()), "{stderr}");
        assert_eq!(names(&home.runner()), before);
        assert_eq!(fs::read(&target).unwrap(), bytes);
        if link {
            assert_eq!(fs::read_link(&config).unwrap(), target);
        } else {
            assert!(names(&config).is_empty());
        }
    }
}

#[test]
fn serve_accepts_a_configuration_naming_the_homes_state_through_a_link() {
    let witness = ConnectionWitness::new();
    let home = ServeHome::new();
    let alias = home.root.path().join("alias");
    symlink(home.useful_home(), &alias).unwrap();
    home.write_development_config(&alias.join("runner/state.json"));
    let (bearer, state) = home.write_enrolled_state(&witness.url);

    assert_eq!(connection_bearer(home.serve(&[]), &witness), bearer);
    assert_eq!(fs::read(home.state()).unwrap(), state);
}

#[test]
fn serve_given_a_configuration_neither_reads_nor_creates_the_runner_home() {
    let witness = ConnectionWitness::new();
    let fixture = ServeStatusFixture::new(&witness.url);
    let useful_home = tempfile::tempdir().unwrap();
    let empty_path = tempfile::tempdir().unwrap();

    let serve = ServeProcess::start(
        serve_with_homes(
            &["--config", &fixture.config],
            Some(useful_home.path()),
            Some(useful_home.path()),
            &empty_path,
        ),
        StandardInput::Null,
    );

    assert_eq!(
        connection_bearer(serve, &witness),
        bearer_of(&enrolled_state_document(&witness.url))
    );
    assert!(names(useful_home.path()).is_empty());
}

#[test]
fn serve_without_a_configuration_connects_with_the_homes_enrolled_state() {
    let witness = ConnectionWitness::new();
    let home = ServeHome::new();
    home.write_development_config(&home.state());
    let (bearer, state) = home.write_enrolled_state(&witness.url);

    assert_eq!(connection_bearer(home.serve(&[]), &witness), bearer);
    assert_eq!(fs::read(home.state()).unwrap(), state);
}

/// Waits, once `witness` has seen `serve` connect, until the home's log holds
/// past its first `written` bytes a complete record of the connection's,
/// one whose `event.name` starts `runner.gateway_`.
fn wait_for_logged_connection(
    home: &ServeHome,
    witness: &ConnectionWitness,
    serve: &mut ServeProcess,
    written: usize,
) {
    if witness.next_connection(serve).is_none() {
        panic!("Runner Serve stopped before connecting");
    }
    poll_until(
        "a logged connection record",
        || {
            let bytes = fs::read(home.log()).unwrap_or_default();
            complete_records(bytes.get(written..).unwrap_or_default())
                .filter_map(|record| record["event.name"].as_str().map(str::to_owned))
                .find(|name| name.starts_with("runner.gateway_"))
        },
        Option::is_some,
    );
}

#[test]
fn serve_appends_its_records_to_the_homes_log_whatever_happens_to_standard_error() {
    let witness = ConnectionWitness::new();
    let home = ServeHome::new();
    home.write_development_config(&home.state());
    home.write_enrolled_state(&witness.url);

    let mut serve = home.serve_with_standard_error_closed();
    wait_for_logged_connection(&home, &witness, &mut serve, 0);
    serve.stop();

    assert_eq!(mode(&home.runner().join("logs")), 0o700);
    assert_eq!(mode(&home.log()), 0o600);
    let first = fs::read(home.log()).unwrap();
    let mut serve = home.serve_with_standard_error_closed();
    wait_for_logged_connection(&home, &witness, &mut serve, first.len());
    serve.stop();

    let both = fs::read(home.log()).unwrap();
    assert!(both.starts_with(&first));
    let mut boots = BTreeSet::new();
    for line in both
        .split(|byte| *byte == b'\n')
        .filter(|line| !line.is_empty())
    {
        let record: serde_json::Map<String, serde_json::Value> = serde_json::from_slice(line)
            .unwrap_or_else(|error| panic!("{error}: {}", String::from_utf8_lossy(line)));
        assert!(record["time"].is_string(), "{record:?}");
        boots.insert(record["service.instance.id"].as_str().unwrap().to_owned());
    }
    assert_eq!(boots.len(), 2, "{boots:?}");
}

// A runner whose configuration names a minimum no disk reaches writes the `low` record
// of its first reading, with that minimum, as it starts.
#[test]
fn serve_records_its_disk_low_against_the_configured_minimum_as_it_starts() {
    const MINIMUM: u64 = 9_007_199_254_740_991;
    let witness = ConnectionWitness::new();
    let home = ServeHome::new();
    home.write_development_config_with_minimum(&home.state(), Some(MINIMUM));
    home.write_enrolled_state(&witness.url);

    let mut serve = home.serve(&[]);
    let record = wait_for_logged_record(&home.log(), &mut serve, "runner.disk_space");
    serve.stop();

    assert_eq!(record["um.disk.state"], "low", "{record}");
    assert_eq!(record["um.disk.minimum_free_bytes"], MINIMUM, "{record}");
}

#[test]
fn status_shows_the_log_the_serving_runner_writes() {
    let witness = ConnectionWitness::new();
    let home = ServeHome::new();
    home.write_development_config(&home.state());
    home.write_enrolled_state(&witness.url);

    let mut serve = home.serve(&[]);
    if witness.next_connection(&mut serve).is_none() {
        panic!("Runner Serve stopped before connecting");
    }
    let output = home.run(&["runner", "show"]);
    serve.stop();

    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let stdout = String::from_utf8(output.stdout).unwrap();
    let log = stdout
        .lines()
        .find_map(|line| line.strip_prefix("log:"))
        .unwrap_or_else(|| panic!("no log line: {stdout}"));
    assert_eq!(Path::new(log.trim_start()), home.log());
    assert!(home.log().is_file());
}

/// Asks `useful runner show` until reclaim reports why the disk is still low.
fn wait_for_status_disk_reclaim(home: &ServeHome, serve: &mut ServeProcess) -> Vec<String> {
    poll_until(
        "a reclaim cause after the disk warning",
        || {
            if let Some(status) = serve.exited() {
                panic!("Runner Serve exited {status} before showing its disk reclaim cause");
            }
            let output = home.run(&["runner", "show"]);
            let lines: Vec<_> = String::from_utf8(output.stdout)
                .unwrap()
                .lines()
                .map(str::to_owned)
                .collect();
            let has_reclaim_cause = output.status.success()
                && lines.windows(2).any(|pair| {
                    pair[0].starts_with("disk warning:") && pair[1].starts_with("disk reclaim:")
                });
            (has_reclaim_cause, lines)
        },
        |(has_reclaim_cause, _)| *has_reclaim_cause,
    )
    .1
}

// The status of a runner whose configuration names a minimum no disk reaches gives the
// reading of its work root, the low warning, and the reason the disk is still low.
#[test]
fn status_shows_the_work_roots_disk_and_a_warning_while_it_is_low() {
    let witness = ConnectionWitness::new();
    let home = ServeHome::new();
    home.write_development_config_with_minimum(&home.state(), Some(9_007_199_254_740_991));
    home.write_enrolled_state(&witness.url);

    let mut serve = home.serve(&[]);
    let lines = wait_for_status_disk_reclaim(&home, &mut serve);
    serve.stop();

    let disk = lines
        .iter()
        .position(|line| line.starts_with("disk:"))
        .unwrap();
    let (_, path) = lines[disk]
        .rsplit_once(" at ")
        .unwrap_or_else(|| panic!("the disk line names no path: {lines:?}"));
    assert_eq!(
        Path::new(path),
        fs::canonicalize(home.runner().join("work")).unwrap(),
        "{lines:?}"
    );
    assert!(lines[disk + 1].starts_with("disk warning:"), "{lines:?}");
    assert!(
        lines
            .get(disk + 2)
            .and_then(|line| line.strip_prefix("disk reclaim:"))
            .is_some_and(|cause| cause.contains("No build caches")),
        "{lines:?}"
    );
}

#[test]
fn serve_without_a_configuration_joins_and_writes_the_homes_state() {
    let witness = ConnectionWitness::new();
    let server = api_test_support::ScriptedHttpServer::respond(join_response(0, &witness.url));
    let home = ServeHome::new();
    home.write_development_config(&home.state());
    let key_file = home.write_join_key_file(&join_base(&server));

    let bearer = connection_bearer(
        home.serve(&["--join-key-file", key_file.to_str().unwrap()]),
        &witness,
    );

    assert_eq!(mode(&home.state()), 0o600);
    let state: serde_json::Value =
        serde_json::from_slice(&fs::read(home.state()).unwrap()).unwrap();
    assert_eq!(bearer, bearer_of(&state));
    server.finish_one();
}

#[test]
fn serve_without_a_configuration_rejoins_a_key_joined_home_whose_credential_is_refused() {
    let rejecting = ConnectionWitness::rejecting();
    let witness = ConnectionWitness::new();
    let server = api_test_support::ScriptedHttpServer::respond(join_response(0, &witness.url));
    let home = ServeHome::new();
    home.write_development_config(&home.state());
    home.write_joined_state(&rejecting.url);
    let key_file = home.write_join_key_file(&join_base(&server));

    let bearer = connection_bearer(
        home.serve(&["--join-key-file", key_file.to_str().unwrap()]),
        &witness,
    );

    assert_eq!(mode(&home.state()), 0o600);
    assert!(!home.journal().exists());
    let state: serde_json::Value =
        serde_json::from_slice(&fs::read(home.state()).unwrap()).unwrap();
    let joined = join_response_body(0, &witness.url);
    assert_eq!(state["runnerId"], joined["runnerId"]);
    assert_eq!(state["currentCredential"]["id"], joined["credentialId"]);
    assert_eq!(state["currentCredential"]["joinKeyId"], JOIN_KEY_ID);
    assert_eq!(bearer, bearer_of(&state));
    let request = server.finish_one();
    let body: serde_json::Value =
        serde_json::from_str(request.split_once("\r\n\r\n").unwrap().1).unwrap();
    assert_eq!(
        body["previousRunnerId"],
        enrolled_state_document(&rejecting.url)["runnerId"]
    );
}

#[test]
fn two_homes_serve_at_once_and_a_second_serve_on_one_home_is_refused() {
    let homes = [ServeHome::new(), ServeHome::new()];
    let witnesses = [ConnectionWitness::new(), ConnectionWitness::new()];
    let mut serving = Vec::new();
    for (home, witness) in homes.iter().zip(&witnesses) {
        home.write_development_config(&home.state());
        let (bearer, state) = home.write_enrolled_state(&witness.url);
        let mut serve = home.serve(&[]);
        let Some(request) = witness.next_connection(&mut serve) else {
            panic!("Runner Serve stopped: {}", serve.stop());
        };
        assert_eq!(header_value(&request, "authorization"), bearer);
        serving.push((serve, state));
    }

    let (exit, stderr) = homes[0].serve(&[]).wait_for_exit();

    assert_eq!(exit.code(), Some(5), "{stderr}");
    assert!(
        complete_records(&fs::read(homes[0].log()).unwrap()).any(|record| {
            record["event.name"] == "runner.work_root" && record["error.type"] == "work_root_in_use"
        }),
        "{stderr}"
    );
    let (first, state) = &mut serving[0];
    assert!(first.exited().is_none());
    assert!(witnesses[0].next_connection(first).is_some());
    assert_eq!(&fs::read(homes[0].state()).unwrap(), state);
    for (serve, _) in serving {
        serve.stop();
    }
}

#[test]
fn serve_with_a_join_key_on_a_home_whose_configuration_names_another_state_sends_no_join() {
    let cloud = TcpListener::bind("127.0.0.1:0").unwrap();
    let home = ServeHome::new();
    let elsewhere = home.root.path().join("elsewhere").join("state.json");
    home.write_development_config(&elsewhere);
    let (_, state) = home.write_enrolled_state("ws://127.0.0.1:1/v1/runner/connect");
    let key_file = home.root.path().join("join-key.json");
    fs::write(
        &key_file,
        join_key_artifact(
            &format!("http://{}", cloud.local_addr().unwrap()),
            &future_expiry(),
        ),
    )
    .unwrap();
    fs::set_permissions(&key_file, Permissions::from_mode(0o600)).unwrap();

    let (exit, stderr) = home
        .serve(&["--join-key-file", key_file.to_str().unwrap()])
        .wait_for_exit();

    assert_eq!(exit.code(), Some(1), "{stderr}");
    assert_eq!(fs::read(home.state()).unwrap(), state);
    assert!(!elsewhere.parent().unwrap().exists());
    assert_no_connection(&cloud);
}

/// A credential secret staged in an enrollment journal: 32 bytes of `0x01`.
const STAGED_SECRET: &str = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE";
const SECOND_ACTIVATION_ID: &str = "rna_01k0z6r1w8f4jy2m7q9v3x5abe";

impl ServeHome {
    fn journal(&self) -> PathBuf {
        self.runner().join(".runner-enrollment.json")
    }

    /// A protected activation file for `activation_id` at Cloud `base`.
    fn write_activation(&self, base: &str, activation_id: &str) -> String {
        let path = self.root.path().join(format!("{activation_id}.json"));
        fs::write(&path, activation_artifact(base, activation_id).to_string()).unwrap();
        fs::set_permissions(&path, Permissions::from_mode(0o600)).unwrap();
        path.to_string_lossy().into_owned()
    }

    /// `useful ARGUMENTS` with this home as `USEFUL_HOME`.
    fn run(&self, arguments: &[&str]) -> Output {
        let useful_home = self.useful_home();
        run_with_env(
            arguments,
            &[
                (USEFUL_HOME_VARIABLE, useful_home.to_str().unwrap()),
                (HOME, self.root.path().to_str().unwrap()),
            ],
        )
    }
}

fn assert_no_connection(cloud: &TcpListener) {
    cloud.set_nonblocking(true).unwrap();
    assert_eq!(
        cloud.accept().unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
}

/// Cloud's 201 to the activation of the home's runner, naming `connection_url`.
fn enrolled_answer(connection_url: &str) -> Vec<u8> {
    let mut body = enrollment_body();
    body["connectionUrl"] = connection_url.into();
    json_http_response("201 Created", body)
}

#[test]
fn serve_with_a_key_on_an_empty_home_initializes_it_and_its_production_configuration_refuses_loopback()
 {
    let cloud = TcpListener::bind("127.0.0.1:0").unwrap();
    let home = ServeHome::new();
    let activation = home.write_activation(
        &format!("http://{}", cloud.local_addr().unwrap()),
        ACTIVATION_ID,
    );

    let (exit, stderr) = home
        .serve(&["--join-key-file", &activation])
        .wait_for_exit();

    assert_eq!(exit.code(), Some(1), "{stderr}");
    assert_layout(&home.useful_home());
    assert!(!home.journal().exists());
    let config: serde_json::Value =
        serde_json::from_slice(&fs::read(home.runner().join("config.json")).unwrap()).unwrap();
    assert_eq!(config["deploymentMode"], "production");
    assert_no_connection(&cloud);
}

#[test]
fn serve_with_a_key_and_no_configuration_writes_the_homes_state_once() {
    let witness = ConnectionWitness::new();
    let server = api_test_support::ScriptedHttpServer::respond(enrolled_answer(&witness.url));
    let home = ServeHome::new();
    home.write_development_config(&home.state());
    let activation = home.write_activation(&join_base(&server), ACTIVATION_ID);

    first_connection(home.serve(&["--join-key-file", &activation]), &witness);

    server.finish_one();
    assert_eq!(mode(&home.state()), 0o600);
    let state = fs::read(home.state()).unwrap();
    let document: serde_json::Value = serde_json::from_slice(&state).unwrap();
    assert_eq!(
        document["currentCredential"]["id"],
        enrollment_body()["credentialId"]
    );

    // An enrolled host serves with its state and reads no other key.
    let cloud = TcpListener::bind("127.0.0.1:0").unwrap();
    let second = home.write_activation(
        &format!("http://{}", cloud.local_addr().unwrap()),
        SECOND_ACTIVATION_ID,
    );
    first_connection(home.serve(&["--join-key-file", &second]), &witness);

    assert_eq!(fs::read(home.state()).unwrap(), state);
    assert_no_connection(&cloud);
}

#[test]
fn serve_without_a_key_or_a_configuration_resends_the_homes_staged_journal() {
    let witness = ConnectionWitness::new();
    let server = api_test_support::ScriptedHttpServer::respond(enrolled_answer(&witness.url));
    let home = ServeHome::new();
    home.write_development_config(&home.state());
    let idempotency_key = "1".repeat(64);
    fs::write(
        home.journal(),
        serde_json::json!({
            "schemaVersion": 1,
            "activationArtifact": activation_artifact(&join_base(&server), ACTIVATION_ID),
            "credentialSecret": STAGED_SECRET,
            "credentialSecretVerifier": verifier_of(STAGED_SECRET),
            "idempotencyKey": idempotency_key,
            "replaceCredential": false,
            "stagedAt": "2026-08-06T12:00:00Z"
        })
        .to_string(),
    )
    .unwrap();
    fs::set_permissions(home.journal(), Permissions::from_mode(0o600)).unwrap();

    first_connection(home.serve(&[]), &witness);

    let request = server.finish_one();
    assert_eq!(header_value(&request, "idempotency-key"), idempotency_key);
    assert!(!home.journal().exists());
    let state: serde_json::Value =
        serde_json::from_slice(&fs::read(home.state()).unwrap()).unwrap();
    assert_eq!(state["currentCredential"]["secret"], STAGED_SECRET);
}

#[test]
fn serve_with_a_key_given_a_configuration_neither_reads_nor_creates_the_runner_home() {
    let witness = ConnectionWitness::new();
    let server = api_test_support::ScriptedHttpServer::respond(enrolled_answer(&witness.url));
    let fixture = ServeHome::new();
    fixture.write_development_config(&fixture.state());
    let config = fixture.runner().join("config.json");
    let activation = fixture.write_activation(&join_base(&server), ACTIVATION_ID);
    let useful_home = tempfile::tempdir().unwrap();

    let serve = ServeProcess::start(
        serve_with_homes(
            &[
                "--join-key-file",
                &activation,
                "--config",
                config.to_str().unwrap(),
            ],
            Some(useful_home.path()),
            Some(fixture.root.path()),
            &fixture.empty_path,
        ),
        StandardInput::Null,
    );
    first_connection(serve, &witness);

    server.finish_one();
    assert_eq!(mode(&fixture.state()), 0o600);
    assert!(names(useful_home.path()).is_empty());
}

#[test]
fn serve_replace_credential_without_a_configuration_asks_the_homes_control_socket() {
    let server = api_test_support::ScriptedHttpServer::respond(json_http_response(
        "201 Created",
        enrollment_body(),
    ));
    let home = ServeHome::new();
    home.write_development_config(&home.state());
    home.write_enrolled_state("ws://127.0.0.1:1/v1/runner/connect");
    let activation = home.write_activation(&join_base(&server), ACTIVATION_ID);
    let replacement = enrollment_body()["credentialId"].clone();
    let socket = ScriptedControlSocket::answering(
        &home.runner().join("control.sock"),
        format!(
            "{}\n",
            serde_json::json!({
                "schemaVersion": 1,
                "outcome": "reloaded",
                "credentialId": replacement
            })
        )
        .into_bytes(),
    );

    let output = home.run(&[
        "runner",
        "serve",
        "--replace-credential",
        "--join-key-file",
        &activation,
        "--json",
    ]);

    assert_eq!(
        socket.request(),
        b"{\"schemaVersion\":1,\"operation\":\"reload_credential\"}\n"
    );
    assert!(output.status.success(), "{output:?}");
    server.finish_one();
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["livePromotion"]["outcome"], "promoted");
    let state: serde_json::Value =
        serde_json::from_slice(&fs::read(home.state()).unwrap()).unwrap();
    assert_eq!(state["pendingCredential"]["id"], replacement);
}

/// `useful runner show` with no `RUNNER` and `useful runner sync`, each with the request it
/// sends and a live runner's answer to it.
fn reading_commands() -> [(&'static [&'static str], &'static [u8], Vec<u8>); 2] {
    [
        (
            &["runner", "show"],
            STATUS_REQUEST,
            CONNECTED_STATUS.to_vec(),
        ),
        (&SYNC, SYNC_REQUEST, SYNCED_IN_NO_MODE.to_vec()),
    ]
}

#[test]
fn reading_commands_on_an_absent_or_empty_home_find_no_runner_and_create_nothing() {
    for (command, _, _) in reading_commands() {
        let home = ServeHome::new();

        let output = home.run(command);

        assert_eq!(output.status.code(), Some(4), "{command:?}: {output:?}");
        assert!(output.stdout.is_empty(), "{command:?}");
        assert!(!home.useful_home().exists(), "{command:?}");

        fs::create_dir(home.useful_home()).unwrap();
        let output = home.run(command);

        assert_eq!(output.status.code(), Some(4), "{command:?}: {output:?}");
        assert!(output.stdout.is_empty(), "{command:?}");
        assert!(names(&home.useful_home()).is_empty(), "{command:?}");
    }
}

#[test]
fn reading_commands_ask_the_homes_default_socket_when_it_holds_no_configuration() {
    for (command, request, response) in reading_commands() {
        let home = ServeHome::new();
        fs::create_dir_all(home.runner()).unwrap();
        let socket =
            ScriptedControlSocket::answering(&home.runner().join("control.sock"), response);

        let output = home.run(command);

        assert_eq!(socket.request(), request, "{command:?}");
        assert_eq!(output.status.code(), Some(0), "{command:?}: {output:?}");
        assert!(!output.stdout.is_empty(), "{command:?}");
        assert_eq!(
            names(&home.runner()),
            BTreeSet::from(["control.sock".to_owned()]),
            "{command:?}"
        );
    }
}

#[test]
fn status_asks_the_socket_the_homes_configuration_names() {
    let home = ServeHome::new();
    fs::create_dir_all(home.runner()).unwrap();
    let elsewhere = home.root.path().join("elsewhere.sock");
    let socket = ScriptedControlSocket::answering(&elsewhere, CONNECTED_STATUS.to_vec());
    let config = home.runner().join("config.json");
    write_status_config_at(&config, &elsewhere);
    let before = fs::read(&config).unwrap();

    let output = home.run(&["runner", "show"]);

    assert_eq!(socket.request(), STATUS_REQUEST);
    assert!(output.status.success(), "{output:?}");
    assert!(
        String::from_utf8(output.stdout)
            .unwrap()
            .contains("rbt_01k0z6r1w8f4jy2m7q9v3x5abc")
    );
    assert_eq!(fs::read(&config).unwrap(), before);
}

#[test]
fn status_fails_on_a_homes_configuration_that_does_not_parse_and_keeps_its_bytes() {
    let home = ServeHome::new();
    fs::create_dir_all(home.runner()).unwrap();
    let config = home.runner().join("config.json");
    fs::write(&config, b"{\"schemaVersion\":").unwrap();

    let output = home.run(&["runner", "show"]);

    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(output.stdout.is_empty());
    assert_eq!(fs::read(&config).unwrap(), b"{\"schemaVersion\":");
    assert_eq!(
        names(&home.runner()),
        BTreeSet::from(["config.json".to_owned()])
    );
}

#[test]
fn status_given_a_configuration_neither_reads_nor_creates_the_runner_home() {
    let fixture = ServeHome::new();
    let socket_path = fixture.root.path().join("runner.sock");
    let socket = ScriptedControlSocket::answering(&socket_path, CONNECTED_STATUS.to_vec());
    let config = fixture.root.path().join("config.json");
    write_status_config_at(&config, &socket_path);
    let useful_home = tempfile::tempdir().unwrap();

    let output = run_with_env(
        &["runner", "show", "--config", config.to_str().unwrap()],
        &[(USEFUL_HOME_VARIABLE, useful_home.path().to_str().unwrap())],
    );

    assert_eq!(socket.request(), STATUS_REQUEST);
    assert!(output.status.success(), "{output:?}");
    assert!(names(useful_home.path()).is_empty());
}

const AGENT_LOGINS: [&str; 3] = ["--check", "credentials.readiness", "--json"];
const DOCTOR_AGENT_LOGINS: [&str; 5] = [
    "runner",
    "doctor",
    "--check",
    "credentials.readiness",
    "--json",
];

/// `useful runner doctor ARGUMENTS` with `PATH` naming only a Git that reports
/// 2.47.0, and `USEFUL_HOME` and `HOME` as given: a variable given `None` is
/// removed.
fn doctor_with_homes(
    arguments: &[&str],
    useful_home: Option<&Path>,
    home: Option<&Path>,
) -> Output {
    let git = fake_git("printf '%s\\n' 'git version 2.47.0'");
    let mut command = Command::new(crate::executable());
    command
        .args(["runner", "doctor"])
        .args(arguments)
        .env("PATH", git.path());
    set_homes(&mut command, useful_home, home);
    command.candidate_output().unwrap()
}

/// The one check result of a `--json` doctor report.
fn only_check(output: &Output) -> serde_json::Value {
    let report: serde_json::Value = serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|error| panic!("{error}: {output:?}"));
    let [check] = <[_; 1]>::try_from(report["checks"].as_array().unwrap().clone()).unwrap();
    check
}

#[test]
fn doctor_disk_space_refuses_invalid_operator_configuration_bounds() {
    use serde_json::json;

    let directory = private_credential_directory();
    let root = directory.path();
    let config = write_runner_config(&directory, "wss://gateway.example.test/v1/runner/connect");
    let mut base: serde_json::Value = serde_json::from_slice(&fs::read(&config).unwrap()).unwrap();
    let work = root.join("workspaces/work");
    fs::create_dir_all(&work).unwrap();
    base["workRoot"] = json!(work);
    base["runnerStatePath"] = json!(root.join("state/runner-state.json"));
    base["controlSocketPath"] = json!(root.join("control/runner.sock"));
    let doctor = |document: &serde_json::Value| {
        fs::write(&config, serde_json::to_vec(document).unwrap()).unwrap();
        doctor_with_homes(
            &[
                "--check",
                "environment.disk-space",
                "--config",
                &config,
                "--json",
            ],
            None,
            None,
        )
    };

    let default = only_check(&doctor(&base));
    assert_eq!(
        default["details"]["minimum_free_bytes"], "5368709120",
        "{default}"
    );

    let invalid = |field: &str, value: serde_json::Value| {
        let mut document = base.clone();
        document[field] = value;
        let output = doctor(&document);
        assert_eq!(output.status.code(), Some(1), "{document}: {output:?}");
        let check = only_check(&output);
        assert_eq!(
            check["code"], "config_invalid",
            "{field}: {document}: {check}"
        );
    };
    for age in [json!(0), json!(3651), json!(-1), json!("14")] {
        invalid("keptRuns", json!({"maximumAgeDays": age}));
    }
    invalid("keptRuns", json!({"maximumTotalBytes": 0}));
    invalid("keptRuns", json!({"maximumAgeDays": 14, "extra": 1}));
    for minimum in [json!(1_u64 << 53), json!(-1), json!(1.5), json!("5")] {
        invalid("minimumFreeDiskBytes", minimum);
    }
    let cache_entries = |paths: &[PathBuf]| {
        paths
            .iter()
            .map(|path| json!({"path": path, "maximumBytes": 1}))
            .collect()
    };
    let many = (0..17)
        .map(|index| root.join(format!("cache-{index}")))
        .collect::<Vec<_>>();
    invalid("buildCaches", cache_entries(&many));
    for path in [
        PathBuf::from("relative-cache"),
        work.join("target"),
        work,
        root.join("workspaces"),
        root.join("state"),
        root.join("state/runner-state.json"),
        root.join("state/logs"),
        root.join("state/logs/archive"),
        root.join("control"),
        root.join("control/runner.sock"),
        PathBuf::from("/"),
    ] {
        invalid("buildCaches", cache_entries(&[path]));
    }
    for other in [root.join("cache"), root.join("cache/nested")] {
        invalid("buildCaches", cache_entries(&[root.join("cache"), other]));
    }
    for directories in [
        json!(["/srv/cache/debug"]),
        json!(["../work"]),
        json!(["debug/../.."]),
        json!([""]),
        json!([1]),
        serde_json::Value::Null,
        json!(vec!["debug/incremental"; 17]),
    ] {
        invalid(
            "buildCaches",
            json!([{"path": root.join("cache"), "maximumBytes": 1, "evictFirst": directories}]),
        );
    }
}

#[test]
fn doctor_agent_logins_on_an_empty_home_is_readiness_unknown_and_creates_nothing() {
    let home = ServeHome::new();
    fs::create_dir(home.useful_home()).unwrap();

    let output = home.run(&DOCTOR_AGENT_LOGINS);

    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert_eq!(only_check(&output)["code"], "readiness_unknown");
    assert!(names(&home.useful_home()).is_empty());
}

#[test]
fn doctor_agent_logins_reads_the_readiness_beside_the_state_the_homes_configuration_names() {
    let home = ServeHome::new();
    let state_directory = home.root.path().join("state");
    fs::create_dir(&state_directory).unwrap();
    fs::set_permissions(&state_directory, Permissions::from_mode(0o700)).unwrap();
    home.write_development_config(&state_directory.join("state.json"));
    record_runner_readiness(
        &state_directory,
        &[serde_json::json!({"provider": "github", "state": "revoked"})],
    );
    // A document at the default layout's place the check must not read.
    record_runner_readiness(
        &home.runner(),
        &[serde_json::json!({"provider": "github", "state": "install_failed"})],
    );

    let output = home.run(&DOCTOR_AGENT_LOGINS);

    assert!(output.status.success(), "{output:?}");
    let check = only_check(&output);
    assert_eq!(check["code"], "ok");
    assert_eq!(check["details"]["github"], "revoked");
    assert_eq!(check["details"]["github_runner_state"], "not_delivered");
    assert_eq!(
        names(&home.runner()),
        BTreeSet::from([
            "config.json".to_owned(),
            "work".to_owned(),
            ".runner-agent-logins.json".to_owned()
        ])
    );
}

#[test]
fn doctor_agent_logins_without_a_useful_home_or_configuration_is_config_required() {
    let output = doctor_with_homes(&AGENT_LOGINS, None, None);

    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert_eq!(only_check(&output)["code"], "config_required");

    let useful_home = tempfile::tempdir().unwrap();
    let absent = useful_home.path().join("no-such-runner.json");
    let arguments = [&AGENT_LOGINS[..], &["--config", absent.to_str().unwrap()]].concat();
    let output = doctor_with_homes(&arguments, Some(useful_home.path()), None);

    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert_eq!(only_check(&output)["code"], "config_invalid");
    assert!(names(useful_home.path()).is_empty());
}

#[test]
fn doctor_default_checks_and_their_report_need_no_useful_home_and_create_none() {
    let root = tempfile::tempdir().unwrap();
    let absent = root.path().join("useful");
    for useful_home in [None, Some(absent.as_path())] {
        let output = doctor_with_homes(&["--json"], useful_home, None);

        assert!(output.status.success(), "{useful_home:?}: {output:?}");
        let check = only_check(&output);
        assert_eq!(check["id"], "environment.command.git", "{useful_home:?}");
        assert_eq!(check["status"], "pass", "{useful_home:?}");
        let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        let output = doctor_with_homes(&[], useful_home, None);

        assert!(output.status.success(), "{useful_home:?}: {output:?}");
        let stdout = String::from_utf8(output.stdout).unwrap();
        for id in ["credentials.readiness", "execution.step-isolation"] {
            assert!(
                report["notRun"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|check| check["id"] == id),
                "{useful_home:?}: {report}"
            );
            assert!(
                stdout
                    .lines()
                    .any(|line| line.split_whitespace().any(|word| word == id)),
                "{useful_home:?}: {stdout}"
            );
        }
        assert!(!absent.exists(), "{useful_home:?}");
    }
}
