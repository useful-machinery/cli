use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;

use super::{
    CandidateCommand, OneShotServer, assert_human_doctor_detail_matches_json,
    private_credential_directory, run_with_env, write_runner_config,
};

const PI_CHECK_ID: &str = "execution.harness.pi-json-v1";
const CAPABILITY_PROBE: &str = "--no-approve --no-extensions --no-skills --no-prompt-templates --no-themes --no-context-files --help";
const CLOSED_PROBES: &[u8] = b"--version\n--no-approve --no-extensions --no-skills --no-prompt-templates --no-themes --no-context-files --help\n";
pub(super) const COMPLETE_HELP: &str = "pi - fixture\nUsage:\n  pi [options] [--] [@files...] [messages...]\n  --mode <mode> Output mode: text, json, or rpc\n  --session-dir <dir> Directory for session storage and lookup\n  --extension, -e <path> Load extension\n  --append-system-prompt <text> Append prompt\n  --approve, -a Trust project files for this run\n";
const LOWER_BOUND_HELP: &str = "pi - fixture\nUsage:\n  pi [options] [@files...] [messages...]\n  --mode <mode> Output mode: text, json, or rpc\n  --session-dir <dir> Directory for session storage and lookup\n  --extension, -e <path> Load extension\n  --append-system-prompt <text> Append prompt\n  --approve, -a Trust project files for this run\n";
const REQUIRED_CAPABILITIES: &str = "json_event_stream,custom_session_directory,extension_loading,system_prompt_append,invocation_scoped_project_trust";

pub(super) struct PiFixture {
    _directory: tempfile::TempDir,
    executable: PathBuf,
    probe_log: PathBuf,
}

impl PiFixture {
    pub(super) fn new(version: &str, help: &str, executable: bool) -> Self {
        Self::with_execution(version, help, executable, "exit 97")
    }

    pub(super) fn with_execution(
        version: &str,
        help: &str,
        executable: bool,
        execution: &str,
    ) -> Self {
        Self::with_execution_and_capability_hook(version, help, executable, execution, ":")
    }

    pub(super) fn with_execution_and_capability_hook(
        version: &str,
        help: &str,
        executable: bool,
        execution: &str,
        capability_hook: &str,
    ) -> Self {
        let directory = tempfile::tempdir().expect("temporary Pi directory should be created");
        let executable_path = directory.path().join("pi");
        let probe_log = directory.path().join("probes.log");
        let mut file = create_executable(&executable_path, executable);
        writeln!(file, "#!/bin/sh").unwrap();
        write_fixture_behavior(
            &mut file,
            &probe_log,
            version,
            help,
            execution,
            capability_hook,
        );

        Self {
            _directory: directory,
            executable: executable_path,
            probe_log,
        }
    }

    fn with_env_node_interpreter(version: &str, help: &str) -> Self {
        let directory = tempfile::tempdir().expect("temporary Pi directory should be created");
        let executable_path = directory.path().join("pi");
        let probe_log = directory.path().join("probes.log");
        let env_executable = std::env::var_os("PATH")
            .and_then(|search_path| {
                std::env::split_paths(&search_path)
                    .map(|directory| directory.join("env"))
                    .find(|candidate| candidate.is_file())
            })
            .expect("env should be available on the inherited PATH");
        let mut executable = create_executable(&executable_path, true);
        writeln!(executable, "#!{} node", env_executable.display()).unwrap();
        drop(executable);

        let mut node = create_executable(&directory.path().join("node"), true);
        writeln!(node, "#!/bin/sh").unwrap();
        writeln!(node, "shift").unwrap();
        write_fixture_behavior(&mut node, &probe_log, version, help, "exit 97", ":");

        Self {
            _directory: directory,
            executable: executable_path,
            probe_log,
        }
    }

    pub(super) fn executable(&self) -> &str {
        self.executable
            .to_str()
            .expect("fake Pi path should be UTF-8")
    }

    pub(super) fn recorded_probes(&self) -> Vec<u8> {
        fs::read(&self.probe_log).unwrap_or_default()
    }

    pub(super) fn path_directory(&self) -> &Path {
        self.executable.parent().unwrap()
    }
}

fn create_executable(path: &Path, executable: bool) -> fs::File {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(if executable { 0o755 } else { 0o644 })
        .open(path)
        .expect("fake executable should be created")
}

fn write_fixture_behavior(
    file: &mut fs::File,
    probe_log: &Path,
    version: &str,
    help: &str,
    execution: &str,
    capability_hook: &str,
) {
    writeln!(
        file,
        "printf '%s\\n' \"$*\" >> {}",
        quote(probe_log.to_str().expect("probe log path should be UTF-8"))
    )
    .unwrap();
    writeln!(file, "case \"$*\" in").unwrap();
    writeln!(file, "  --version) printf '%s\\n' {} ;;", quote(version)).unwrap();
    writeln!(
        file,
        "  {}) printf '%s' {}; {capability_hook} ;;",
        quote(CAPABILITY_PROBE),
        quote(help)
    )
    .unwrap();
    writeln!(file, "  *) {execution} ;;").unwrap();
    writeln!(file, "esac").unwrap();
}

pub(super) fn quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\"'\"'"))
}

fn pi_doctor(path: &Path, environment: &[(&str, &str)], json: bool) -> std::process::Output {
    let path = path.to_str().expect("controlled PATH should be UTF-8");
    let mut environment = Vec::from(environment);
    environment.push(("PATH", path));
    let mut arguments = vec!["runner", "doctor", "--check", PI_CHECK_ID];
    if json {
        arguments.push("--json");
    }
    run_with_env(&arguments, &environment)
}

fn pi_doctor_json(path: &Path, environment: &[(&str, &str)]) -> std::process::Output {
    pi_doctor(path, environment, true)
}

fn pi_doctor_human(path: &Path, environment: &[(&str, &str)]) -> std::process::Output {
    pi_doctor(path, environment, false)
}

fn controlled_path_for(executable: &Path) -> tempfile::TempDir {
    let directory = tempfile::tempdir().expect("controlled Pi PATH should be created");
    symlink(executable, directory.path().join("pi"))
        .expect("controlled Pi PATH should link its selected executable");
    directory
}

fn conformance_executable() -> Option<PathBuf> {
    std::env::var_os("USEFUL_PI_CONFORMANCE_EXECUTABLE")
        .map(PathBuf::from)
        .filter(|path| path.to_string_lossy().ends_with("-pi-1.12.0/bin/pi"))
}

fn require_conformance_executable() -> PathBuf {
    conformance_executable().unwrap_or_else(|| {
        panic!("USEFUL_PI_CONFORMANCE_EXECUTABLE must name the pinned Pi 1.12.0 executable")
    })
}

fn report_code(output: &std::process::Output) -> String {
    serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap()["checks"][0]["code"]
        .as_str()
        .unwrap()
        .to_owned()
}

fn assert_invalid_runner_gateway(output: &std::process::Output) {
    assert!(!output.stderr.is_empty());
}

#[test]
fn doctor_selects_path_pi_and_uses_only_the_two_closed_probes() {
    let fixture = PiFixture::new("0.99.1", COMPLETE_HELP, true);
    let first_agent_directory = tempfile::tempdir().expect("first Pi agent directory");
    let second_agent_directory = tempfile::tempdir().expect("second Pi agent directory");
    let first_settings = br#"{"defaultProjectTrust":"never"}"#;
    let second_settings = br#"{"defaultProjectTrust":"always"}"#;
    let first_trust = br#"{"/fixture":true}"#;
    let second_trust = br#"{"/fixture":false}"#;
    for (directory, settings, trust) in [
        (
            &first_agent_directory,
            first_settings.as_slice(),
            first_trust.as_slice(),
        ),
        (
            &second_agent_directory,
            second_settings.as_slice(),
            second_trust.as_slice(),
        ),
    ] {
        fs::write(directory.path().join("settings.json"), settings).unwrap();
        fs::write(directory.path().join("trust.json"), trust).unwrap();
    }
    let first_path = controlled_path_for(Path::new(fixture.executable()));
    let second_path = controlled_path_for(Path::new(fixture.executable()));

    let mut reports = Vec::new();
    for (path, agent_directory) in [
        (first_path.path(), first_agent_directory.path()),
        (second_path.path(), second_agent_directory.path()),
    ] {
        let output = pi_doctor_json(
            path,
            &[("PI_CODING_AGENT_DIR", agent_directory.to_str().unwrap())],
        );
        assert!(output.status.success());
        assert!(output.stderr.is_empty());
        reports.push(serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap());
    }

    assert_eq!(reports[0], reports[1]);
    assert_eq!(reports[0]["checks"][0]["id"], PI_CHECK_ID);
    assert_eq!(reports[0]["checks"][0]["status"], "pass");
    assert_eq!(reports[0]["checks"][0]["details"]["version"], "0.99.1");
    assert_eq!(reports[0]["checks"][0]["details"]["profile"], "PiJsonV1");
    assert_eq!(
        reports[0]["checks"][0]["details"]["supportedRange"],
        ">=0.84.2 <0.88.0 || =0.99.1 || =1.2.0 || =1.3.0 || =1.6.1 || =1.7.0 || =1.8.0 || =1.10.0 || =1.11.0 || =1.12.0"
    );
    assert_eq!(
        reports[0]["checks"][0]["details"]["capabilities"],
        REQUIRED_CAPABILITIES
    );
    assert_eq!(
        Path::new(
            reports[0]["checks"][0]["details"]["executablePath"]
                .as_str()
                .unwrap()
        ),
        fs::canonicalize(&fixture.executable).unwrap()
    );
    assert_eq!(
        fixture.recorded_probes(),
        [CLOSED_PROBES, CLOSED_PROBES].concat()
    );
    for (directory, settings, trust) in [
        (
            &first_agent_directory,
            first_settings.as_slice(),
            first_trust.as_slice(),
        ),
        (
            &second_agent_directory,
            second_settings.as_slice(),
            second_trust.as_slice(),
        ),
    ] {
        assert_eq!(
            fs::read(directory.path().join("settings.json")).unwrap(),
            settings
        );
        assert_eq!(
            fs::read(directory.path().join("trust.json")).unwrap(),
            trust
        );
    }
}

#[test]
fn doctor_isolates_the_environment_and_working_directory_of_both_probes() {
    let directory_variables = [
        "HOME",
        "PI_CODING_AGENT_DIR",
        "XDG_CONFIG_HOME",
        "XDG_CACHE_HOME",
        "XDG_DATA_HOME",
        "XDG_STATE_HOME",
    ];
    let directory = tempfile::tempdir().expect("Pi probe fixture directory");
    let root = directory.path().canonicalize().unwrap();
    let caller = root.join("caller");
    fs::create_dir(&caller).unwrap();
    let source = root.join("probe.rs");
    // Shell interpreters add environment entries before a script can record them.
    fs::write(
        &source,
        format!(
            r#"
use std::io::Write as _;

fn main() {{
    let (log, output) = match std::env::args().nth(1).unwrap().as_str() {{
        "--version" => ("version.env", "0.84.2\n"),
        "--no-approve" => ("help.env", {COMPLETE_HELP:?}),
        _ => std::process::exit(97),
    }};
    let path = std::env::current_exe().unwrap().with_file_name(log);
    let mut file = std::fs::File::create_new(path).unwrap();
    writeln!(file, "{{}}", std::env::current_dir().unwrap().display()).unwrap();
    for (name, value) in std::env::vars() {{
        writeln!(file, "{{name}}={{value}}").unwrap();
    }}
    print!("{{output}}");
}}
"#,
        ),
    )
    .unwrap();
    let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
    let compilation = Command::new(rustc)
        .arg(&source)
        .arg("-o")
        .arg(root.join("pi"))
        .output()
        .expect("compile the Pi probe fixture");
    assert!(
        compilation.status.success(),
        "{}",
        String::from_utf8_lossy(&compilation.stderr)
    );

    let output = Command::new(crate::executable())
        .args(["runner", "doctor", "--check", PI_CHECK_ID, "--json"])
        .current_dir(&caller)
        .env_clear()
        .env("PATH", &root)
        .env("TMPDIR", &root)
        .envs(directory_variables.map(|name| (name, &caller)))
        .env("FORCE_COLOR", "1")
        .env("PI_PROBE_TEST_SENTINEL", "caller only")
        .candidate_output()
        .expect("runner doctor should run");
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(report_code(&output), "ok");

    for log in ["version.env", "help.env"] {
        let snapshot = fs::read_to_string(root.join(log)).unwrap();
        let (cwd, environment) = snapshot.split_once('\n').unwrap();
        let cwd = Path::new(cwd);
        assert_ne!(cwd, caller, "{log} ran in the caller's directory");
        let mut observed = environment
            .lines()
            .map(|line| line.split_once('=').unwrap())
            .collect::<BTreeMap<_, _>>();
        for (name, expected) in [
            ("PATH", root.to_str().unwrap()),
            ("PI_OFFLINE", "1"),
            ("PI_SKIP_VERSION_CHECK", "1"),
            ("PI_TELEMETRY", "0"),
            ("FORCE_COLOR", "0"),
            ("NO_COLOR", "1"),
        ] {
            assert_eq!(observed.remove(name), Some(expected), "{log}: {name}");
        }
        for name in directory_variables {
            let value = observed
                .remove(name)
                .unwrap_or_else(|| panic!("{log}: missing {name}"));
            let directory = Path::new(value);
            assert!(directory.is_absolute(), "{log}: {name} was {directory:?}");
            assert_ne!(directory, caller, "{log}: inherited {name}");
        }
        assert!(
            observed.is_empty(),
            "{log}: unexpected environment {observed:?}"
        );
    }
}

#[test]
fn human_doctor_reports_pi_policy_when_missing_and_unsupported() {
    let missing = tempfile::tempdir().expect("missing Pi directory should be created");
    let missing_human = pi_doctor_human(missing.path(), &[]);
    let missing_json = pi_doctor_json(missing.path(), &[]);
    let missing_report: serde_json::Value = serde_json::from_slice(&missing_json.stdout).unwrap();

    assert_eq!(missing_human.status.code(), Some(1));
    assert_eq!(missing_json.status.code(), Some(1));
    for (label, key) in [
        ("profile", "profile"),
        ("supported range", "supportedRange"),
    ] {
        assert_human_doctor_detail_matches_json(&missing_human, &missing_report, label, key);
    }

    let unsupported = PiFixture::new("0.88.0", COMPLETE_HELP, true);
    let unsupported_human = pi_doctor_human(unsupported.path_directory(), &[]);
    let unsupported_json = pi_doctor_json(unsupported.path_directory(), &[]);
    let unsupported_report: serde_json::Value =
        serde_json::from_slice(&unsupported_json.stdout).unwrap();

    assert_eq!(unsupported_human.status.code(), Some(1));
    assert_eq!(unsupported_json.status.code(), Some(1));
    for (label, key) in [
        ("profile", "profile"),
        ("observed version", "version"),
        ("supported range", "supportedRange"),
    ] {
        assert_human_doctor_detail_matches_json(
            &unsupported_human,
            &unsupported_report,
            label,
            key,
        );
    }
    assert_ne!(
        unsupported_report["checks"][0]["details"]["version"],
        unsupported_report["checks"][0]["details"]["supportedRange"]
    );
}

#[test]
fn doctor_passes_a_newer_pi_as_untested_and_reports_qualification() {
    for (version, qualification) in [
        ("0.85.1", "supported_range"),
        ("0.86.1", "supported_range"),
        ("0.87.1", "supported_range"),
        ("1.2.0", "supported_range"),
        ("1.3.0", "supported_range"),
        ("1.3.1", "untested"),
        ("1.4.0", "untested"),
        ("1.6.1", "supported_range"),
        ("1.7.0", "supported_range"),
        ("1.8.0", "supported_range"),
        ("1.9.0", "untested"),
        ("1.10.0", "supported_range"),
        ("1.11.0", "supported_range"),
        ("1.12.0", "supported_range"),
        ("1.13.0", "untested"),
        ("2.0.0", "untested"),
    ] {
        let fixture = PiFixture::new(version, COMPLETE_HELP, true);
        let json = pi_doctor_json(fixture.path_directory(), &[]);
        assert_eq!(json.status.code(), Some(0), "{version}");
        let report: serde_json::Value = serde_json::from_slice(&json.stdout).unwrap();
        let check = &report["checks"][0];
        assert_eq!(check["status"], "pass", "{version}");
        assert_eq!(check["code"], "ok", "{version}");
        assert_eq!(check["details"]["version"], version, "{version}");
        assert_eq!(
            check["details"]["qualification"], qualification,
            "{version}"
        );
        assert_eq!(check["details"]["qualificationVersion"], "1.12.0");
        assert_eq!(fixture.recorded_probes(), CLOSED_PROBES, "{version}");

        let human = pi_doctor_human(fixture.path_directory(), &[]);
        assert_eq!(human.status.code(), Some(0), "{version}");
        assert_human_doctor_detail_matches_json(&human, &report, "qualification", "qualification");
    }
}

#[test]
fn human_doctor_reports_pi_qualification_anchor_when_missing() {
    let missing = tempfile::tempdir().expect("missing Pi directory should be created");
    let human = pi_doctor_human(missing.path(), &[]);
    let json = pi_doctor_json(missing.path(), &[]);
    let report: serde_json::Value = serde_json::from_slice(&json.stdout).unwrap();
    let human_stdout = String::from_utf8_lossy(&human.stdout);
    let missing = [
        (
            "human",
            !human_stdout
                .lines()
                .any(|line| line.trim().starts_with("qualification version: ")),
        ),
        (
            "json",
            report["checks"][0]["details"]["qualificationVersion"]
                .as_str()
                .is_none(),
        ),
    ]
    .into_iter()
    .filter_map(|(format, missing)| missing.then_some(format))
    .collect::<Vec<_>>();

    assert!(
        missing.is_empty(),
        "Pi qualification anchor missing from report formats {missing:?}"
    );
}

#[test]
fn doctor_path_lookup_skips_candidates_not_executable_by_current_user() {
    let inaccessible = PiFixture::new("0.84.2", COMPLETE_HELP, true);
    fs::set_permissions(inaccessible.executable(), fs::Permissions::from_mode(0o001)).unwrap();
    let compatible = PiFixture::new("0.84.2", LOWER_BOUND_HELP, true);
    let ordered_path =
        std::env::join_paths([inaccessible.path_directory(), compatible.path_directory()]).unwrap();

    let output = pi_doctor_json(Path::new(&ordered_path), &[]);

    assert!(
        output.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(inaccessible.recorded_probes().is_empty());
    assert_eq!(compatible.recorded_probes(), CLOSED_PROBES);
}

#[test]
fn doctor_preserves_selected_path_for_env_interpreter_resolution() {
    let fixture = PiFixture::with_env_node_interpreter("0.84.2", COMPLETE_HELP);

    let output = pi_doctor_json(fixture.path_directory(), &[]);

    assert!(
        output.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(fixture.recorded_probes(), CLOSED_PROBES);
}

#[test]
fn doctor_reports_every_closed_installation_failure_with_exact_probe_boundaries() {
    let missing_directory = tempfile::tempdir().expect("missing Pi directory");
    let missing_output = pi_doctor_json(missing_directory.path(), &[]);
    assert_eq!(missing_output.status.code(), Some(1));
    assert_eq!(report_code(&missing_output), "missing_pi_installation");

    let unexecutable_directory = tempfile::tempdir().expect("unexecutable Pi directory");
    let unexecutable = unexecutable_directory.path().join("pi");
    fs::write(&unexecutable, "#!/definitely/missing/interpreter\n").unwrap();
    fs::set_permissions(&unexecutable, fs::Permissions::from_mode(0o755)).unwrap();
    let unexecutable_output = pi_doctor_json(unexecutable_directory.path(), &[]);
    assert_eq!(unexecutable_output.status.code(), Some(1));
    assert_eq!(
        report_code(&unexecutable_output),
        "unexecutable_pi_installation"
    );

    for (versions, expected_code) in [
        (
            [
                "not-a-version",
                "0.84.2-rc.1",
                "0.084.2",
                "0.84",
                "1.4.0-rc.1",
            ]
            .as_slice(),
            "malformed_pi_version",
        ),
        (
            [
                "0.83.0", "0.84.1", "0.95.0", "0.99.0", "0.99.2", "0.100.0", "1.1.0", "1.2.1",
            ]
            .as_slice(),
            "unsupported_pi_version",
        ),
    ] {
        for version in versions {
            let fixture = PiFixture::new(version, COMPLETE_HELP, true);
            let output = pi_doctor_json(fixture.path_directory(), &[]);
            assert_eq!(output.status.code(), Some(1), "{version}");
            assert!(output.stderr.is_empty(), "{version}");
            assert_eq!(report_code(&output), expected_code, "{version}");
            assert_eq!(fixture.recorded_probes(), b"--version\n", "{version}");
        }
    }

    let malformed_help = PiFixture::new("0.84.2", "not Pi help\n", true);
    let output = pi_doctor_json(malformed_help.path_directory(), &[]);
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stderr.is_empty());
    assert_eq!(report_code(&output), "malformed_pi_capabilities");
    assert_eq!(malformed_help.recorded_probes(), CLOSED_PROBES);

    for (flag, capability) in [
        ("--mode ", "json_event_stream"),
        ("--session-dir ", "custom_session_directory"),
        ("--extension,", "extension_loading"),
        ("--append-system-prompt ", "system_prompt_append"),
        ("--approve,", "invocation_scoped_project_trust"),
    ] {
        let help = COMPLETE_HELP
            .lines()
            .filter(|line| !line.trim_start().starts_with(flag))
            .collect::<Vec<_>>()
            .join("\n");
        let fixture = PiFixture::new("0.84.2", &help, true);
        let output = pi_doctor_json(fixture.path_directory(), &[]);

        assert_eq!(output.status.code(), Some(1), "{flag}");
        assert!(output.stderr.is_empty(), "{flag}");
        let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        let check = &report["checks"][0];
        assert_eq!(check["code"], "unsupported_pi_capability", "{flag}");
        assert_eq!(check["details"]["capability"], capability, "{flag}");
        assert_eq!(fixture.recorded_probes(), CLOSED_PROBES, "{flag}");
    }
}

#[test]
fn runner_initialization_probes_path_once_and_remains_command_capable_without_compatible_pi() {
    let runner_directory = private_credential_directory();
    let config_path = write_runner_config(
        &runner_directory,
        "https://not-a-websocket.example.test/v1/runner/connect",
    );
    let empty_path = tempfile::tempdir().expect("empty runner PATH");
    let serve_args = ["runner", "serve", "--config", config_path.as_str()];
    let output = run_with_env(
        &serve_args,
        &[("PATH", empty_path.path().to_str().unwrap())],
    );
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert_invalid_runner_gateway(&output);

    let fixture = PiFixture::new("0.84.2", COMPLETE_HELP, true);
    let output = run_with_env(
        &serve_args,
        &[("PATH", fixture.path_directory().to_str().unwrap())],
    );
    assert_eq!(output.status.code(), Some(1));
    assert_invalid_runner_gateway(&output);
    assert_eq!(fixture.recorded_probes(), CLOSED_PROBES);

    let incompatible = PiFixture::new("0.99.0", COMPLETE_HELP, true);
    let output = run_with_env(
        &serve_args,
        &[("PATH", incompatible.path_directory().to_str().unwrap())],
    );
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert_invalid_runner_gateway(&output);
    assert_eq!(incompatible.recorded_probes(), b"--version\n");
}

#[test]
fn runner_serve_does_not_fall_back_after_the_first_path_candidate_fails() {
    let runner_directory = private_credential_directory();
    let config_path = write_runner_config(
        &runner_directory,
        "https://not-a-websocket.example.test/v1/runner/connect",
    );
    let incompatible = PiFixture::new("0.99.0", COMPLETE_HELP, true);
    let compatible = PiFixture::new("0.84.2", COMPLETE_HELP, true);
    let path =
        std::env::join_paths([incompatible.path_directory(), compatible.path_directory()]).unwrap();

    let output = run_with_env(
        &["runner", "serve", "--config", config_path.as_str()],
        &[("PATH", path.to_str().unwrap())],
    );

    assert_eq!(output.status.code(), Some(1));
    assert_invalid_runner_gateway(&output);
    assert_eq!(incompatible.recorded_probes(), b"--version\n");
    assert!(compatible.recorded_probes().is_empty());
}

fn runner_serve_stderr_against_terminating_gateway(fixture: &PiFixture) -> std::process::Output {
    // The gateway rejects the upgrade so Runner Serve terminates after startup.
    let gateway = OneShotServer::respond("400 Bad Request", None, &[]);
    let gateway_url =
        gateway
            .api_url
            .replacen("http://", "ws://", 1)
            .replacen("/api", "/v1/runner/connect", 1);
    // Runner control sockets require a short lexical Unix path.
    let runner_directory = tempfile::tempdir_in("/tmp").expect("short runner directory");
    fs::set_permissions(runner_directory.path(), fs::Permissions::from_mode(0o700))
        .expect("protect short runner directory");
    let config_path = write_runner_config(&runner_directory, &gateway_url);
    let output = run_with_env(
        &["runner", "serve", "--config", config_path.as_str()],
        &[
            ("PATH", fixture.path_directory().to_str().unwrap()),
            ("OTEL_SDK_DISABLED", "true"),
        ],
    );
    gateway.finish();
    output
}

fn harness_untested_records(output: &std::process::Output) -> Vec<serde_json::Value> {
    String::from_utf8_lossy(&output.stderr)
        .lines()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .filter(|record| record["event.name"] == "runner.harness_untested")
        .collect()
}

#[test]
fn runner_serve_records_harness_untested_for_a_newer_pi_and_still_fails_for_the_gateway() {
    let untested = PiFixture::new("1.13.0", COMPLETE_HELP, true);
    let output = runner_serve_stderr_against_terminating_gateway(&untested);
    assert_eq!(output.status.code(), Some(5));
    assert_eq!(untested.recorded_probes(), CLOSED_PROBES);
    let records = harness_untested_records(&output);
    assert_eq!(records.len(), 1);
    assert_eq!(records[0]["um.harness.profile"], "PiJsonV1");
    assert_eq!(records[0]["um.harness.version"], "1.13.0");
    assert_eq!(records[0]["um.harness.qualification_version"], "1.12.0");

    let qualified = PiFixture::new("1.12.0", COMPLETE_HELP, true);
    let output = runner_serve_stderr_against_terminating_gateway(&qualified);
    assert_eq!(output.status.code(), Some(5));
    assert_eq!(qualified.recorded_probes(), CLOSED_PROBES);
    assert!(harness_untested_records(&output).is_empty());
}

#[test]
#[ignore = "requires pinned harness"]
fn pinned_real_pi_validation_ignores_ambient_force_color() {
    let executable = require_conformance_executable();

    let path = controlled_path_for(&executable);
    let baseline = pi_doctor_json(path.path(), &[]);
    let force_color = pi_doctor_json(path.path(), &[("FORCE_COLOR", "1")]);

    assert!(baseline.status.success());
    assert_eq!(
        (force_color.status.code(), report_code(&force_color)),
        (Some(0), "ok".to_owned())
    );
    assert_eq!(baseline.stdout, force_color.stdout);
}

#[test]
#[ignore = "requires pinned harness"]
fn pinned_real_pi_validation_does_not_read_trust_or_execute_project_extensions() {
    let executable = require_conformance_executable();
    let project_directory = tempfile::tempdir().expect("temporary Pi project directory");
    let extensions_directory = project_directory.path().join(".pi/extensions");
    fs::create_dir_all(&extensions_directory).expect("extensions directory should be created");
    let marker = project_directory.path().join("extension-executed");
    let marker_literal =
        serde_json::to_string(marker.to_str().expect("marker path should be UTF-8"))
            .expect("marker path should encode as JavaScript string");
    fs::write(
        extensions_directory.join("validation-proof.ts"),
        format!(
            "import {{ writeFileSync }} from \"node:fs\";\n\
             writeFileSync({marker_literal}, \"executed\");\n\
             export default function () {{}}\n"
        ),
    )
    .expect("proof extension should be written");
    let agent_directory = tempfile::tempdir().expect("temporary Pi agent directory");
    fs::write(
        agent_directory.path().join("settings.json"),
        br#"{"defaultProjectTrust":"never"}"#,
    )
    .expect("global Pi settings should be written");
    let canonical_project = fs::canonicalize(project_directory.path())
        .expect("temporary Pi project directory should canonicalize");
    fs::write(
        agent_directory.path().join("trust.json"),
        serde_json::to_vec(&serde_json::json!({
            (canonical_project.to_str().expect("project path should be UTF-8")): true
        }))
        .expect("saved trust should encode"),
    )
    .expect("saved trust should be written");

    let path = controlled_path_for(&executable);
    let output = std::process::Command::new(crate::executable())
        .args(["runner", "doctor", "--check", PI_CHECK_ID, "--json"])
        .current_dir(project_directory.path())
        .env("PATH", path.path())
        .env("PI_CODING_AGENT_DIR", agent_directory.path())
        .candidate_output()
        .expect("runner doctor should run");

    assert!(output.status.success());
    assert!(
        !marker.exists(),
        "installation validation read saved trust and executed a project extension"
    );
}

#[test]
#[ignore = "requires pinned harness"]
fn pinned_real_pi_conformance_executable_is_exact_and_independent_of_saved_trust() {
    let executable = require_conformance_executable();
    let first_agent_directory = tempfile::tempdir().expect("first pinned Pi agent directory");
    let second_agent_directory = tempfile::tempdir().expect("second pinned Pi agent directory");
    let first_settings = br#"{"defaultProjectTrust":"ask"}"#;
    let second_settings = br#"{"defaultProjectTrust":"always"}"#;
    let first_trust = br#"{"/saved":false}"#;
    let second_trust = br#"{"/saved":true}"#;
    for (directory, settings, trust) in [
        (
            &first_agent_directory,
            first_settings.as_slice(),
            first_trust.as_slice(),
        ),
        (
            &second_agent_directory,
            second_settings.as_slice(),
            second_trust.as_slice(),
        ),
    ] {
        fs::write(directory.path().join("settings.json"), settings).unwrap();
        fs::write(directory.path().join("trust.json"), trust).unwrap();
    }
    let first_path = controlled_path_for(&executable);
    let second_path = controlled_path_for(&executable);

    let reports = [
        (first_path.path(), first_agent_directory.path()),
        (second_path.path(), second_agent_directory.path()),
    ]
    .map(|(path, agent_directory)| {
        let output = pi_doctor_json(
            path,
            &[("PI_CODING_AGENT_DIR", agent_directory.to_str().unwrap())],
        );
        assert!(output.status.success());
        assert!(output.stderr.is_empty());
        serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap()
    });

    assert_eq!(reports[0], reports[1]);
    let details = &reports[0]["checks"][0]["details"];
    assert_eq!(details["version"], "1.12.0");
    assert_eq!(details["profile"], "PiJsonV1");
    assert_eq!(
        details["supportedRange"],
        ">=0.84.2 <0.88.0 || =0.99.1 || =1.2.0 || =1.3.0 || =1.6.1 || =1.7.0 || =1.8.0 || =1.10.0 || =1.11.0 || =1.12.0"
    );
    assert_eq!(details["capabilities"], REQUIRED_CAPABILITIES);
    assert_eq!(
        Path::new(details["executablePath"].as_str().unwrap()),
        fs::canonicalize(executable).unwrap()
    );
    for (directory, settings, trust) in [
        (
            &first_agent_directory,
            first_settings.as_slice(),
            first_trust.as_slice(),
        ),
        (
            &second_agent_directory,
            second_settings.as_slice(),
            second_trust.as_slice(),
        ),
    ] {
        assert_eq!(
            fs::read(directory.path().join("settings.json")).unwrap(),
            settings
        );
        assert_eq!(
            fs::read(directory.path().join("trust.json")).unwrap(),
            trust
        );
    }
}
