use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::os::unix::fs::{OpenOptionsExt as _, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;

use super::pi_installation::quote;
use super::{CandidateCommand, assert_human_doctor_detail_matches_json, run_with_env};

const CODEX_CHECK_ID: &str = "execution.harness.codex-app-server-v1";
const CLOSED_PROBES: &[u8] = b"--version\napp-server generate-json-schema --out ../schemas\n";
const REQUIRED_CAPABILITIES: &str = "app_server_schema_v1";
const SCHEMA_FILES: [&str; 9] = [
    "ClientNotification.json",
    "ClientRequest.json",
    "ServerNotification.json",
    "ServerRequest.json",
    "v1/InitializeParams.json",
    "v2/ThreadStartParams.json",
    "v2/ThreadStartResponse.json",
    "v2/TurnInterruptParams.json",
    "v2/TurnStartParams.json",
];

const HELPER_EXECUTION: &str = r#"for argument in "$@"; do
  case "$argument" in
    sqlite_home=\"*\")
      CODEX_FIXTURE_SQLITE_HOME=${argument#sqlite_home=\"}
      CODEX_FIXTURE_SQLITE_HOME=${CODEX_FIXTURE_SQLITE_HOME%\"}
      export CODEX_FIXTURE_SQLITE_HOME ;;
  esac
done
printf 'codex fixture diagnostic\n' >&2
exec "$CODEX_FIXTURE_HELPER" --exact workflow_run::codex_app_server_fixture --ignored --test-threads=1 3>&1 >/dev/null"#;

fn codex_schema_fixture(schema_release: &str) -> PathBuf {
    crate::fixture_root()
        .join("tests/fixtures/codex-app-server-v1-schema")
        .join(schema_release)
}

pub(super) struct CodexFixture {
    _directory: tempfile::TempDir,
    executable: PathBuf,
    path_executable: PathBuf,
    probe_log: PathBuf,
}

impl CodexFixture {
    fn new(version: &str, schema_compatible: bool, capability_success: bool) -> Self {
        Self::build(
            version,
            "",
            (!schema_compatible).then_some(("ServerNotification.json", "{}\n")),
            capability_success,
            None,
            None,
        )
    }

    pub(super) fn with_execution(version: &str) -> Self {
        Self::with_execution_and_capability_hook(version, HELPER_EXECUTION, None)
    }

    pub(super) fn with_execution_and_capability_hook(
        version: &str,
        execution: &str,
        capability_hook: Option<&str>,
    ) -> Self {
        Self::build(version, "", None, true, Some(execution), capability_hook)
    }

    fn build(
        version: &str,
        schema_release: &str,
        schema_override: Option<(&str, &str)>,
        capability_success: bool,
        execution: Option<&str>,
        capability_hook: Option<&str>,
    ) -> Self {
        let directory = tempfile::tempdir().expect("temporary Codex directory should be created");
        let executable = directory.path().join("codex-real");
        let path_executable = directory.path().join("codex");
        let probe_log = directory.path().join("probes.log");
        let schema_fixture = codex_schema_fixture(schema_release);
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o755)
            .open(&executable)
            .expect("fake Codex should be created");
        writeln!(file, "#!/bin/sh").unwrap();
        writeln!(
            file,
            "printf '%s\\n' \"$*\" >> {}",
            quote(probe_log.to_str().unwrap())
        )
        .unwrap();
        writeln!(file, "case \"$*\" in").unwrap();
        writeln!(
            file,
            "  --version) printf '%s\\n' {} ;;",
            quote(&format!("codex-cli {version}"))
        )
        .unwrap();
        writeln!(
            file,
            "  'app-server generate-json-schema --out ../schemas')"
        )
        .unwrap();
        for relative in SCHEMA_FILES {
            let contents = if let Some((name, contents)) = schema_override
                && name == relative
            {
                contents.to_owned()
            } else {
                fs::read_to_string(schema_fixture.join(relative)).unwrap()
            };
            writeln!(
                file,
                "    printf '%s' {} > \"$4/{}\"",
                quote(&contents),
                relative
            )
            .unwrap();
        }
        writeln!(file, "    test -z \"${{OPENAI_API_KEY+x}}\"").unwrap();
        writeln!(file, "    test -z \"${{CODEX_API_KEY+x}}\"").unwrap();
        writeln!(file, "    test -z \"${{AWS_SECRET_ACCESS_KEY+x}}\"").unwrap();
        writeln!(
            file,
            "    case \"$CODEX_HOME\" in *scherzo-codex-validation-*/codex-home) ;; *) exit 89 ;; esac"
        )
        .unwrap();
        if capability_success {
            if let Some(hook) = capability_hook {
                writeln!(file, "{hook}").unwrap();
            }
            writeln!(file, "    ;; ").unwrap();
        } else {
            writeln!(file, "    exit 88 ;; ").unwrap();
        }
        if let Some(execution) = execution {
            writeln!(file, "  *'app-server --strict-config --listen stdio://')").unwrap();
            writeln!(file, "{execution}").unwrap();
            writeln!(file, "    ;;").unwrap();
        }
        writeln!(file, "  *) exit 97 ;; ").unwrap();
        writeln!(file, "esac").unwrap();
        drop(file);
        symlink(&executable, &path_executable).expect("PATH Codex should link to the fixture");

        Self {
            _directory: directory,
            executable,
            path_executable,
            probe_log,
        }
    }

    pub(super) fn path_directory(&self) -> &Path {
        self.path_executable.parent().unwrap()
    }

    pub(super) fn recorded_probes(&self) -> Vec<u8> {
        fs::read(&self.probe_log).unwrap_or_default()
    }

    fn record_probe_context(&self) {
        // Capture the environment before the fixture's shell can add variables.
        let source = self.executable.with_file_name("codex_probe.rs");
        fs::write(
            &source,
            r#"
use std::io::Write as _;
use std::os::unix::process::CommandExt as _;

fn main() {
    let log = match std::env::args().nth(1).as_deref() {
        Some("--version") => "version.env",
        Some("app-server") => "schema.env",
        _ => std::process::exit(97),
    };
    let executable = std::env::current_exe().unwrap();
    let mut file = std::fs::File::create_new(executable.with_file_name(log)).unwrap();
    writeln!(file, "{}", std::env::current_dir().unwrap().display()).unwrap();
    for (name, value) in std::env::vars() {
        writeln!(file, "{name}={value}").unwrap();
    }
    let error = std::process::Command::new(executable.with_extension("sh"))
        .args(std::env::args_os().skip(1))
        .exec();
    panic!("execute shell fixture: {error}");
}
"#,
        )
        .unwrap();
        fs::rename(&self.executable, self.executable.with_extension("sh")).unwrap();
        let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
        let compilation = Command::new(rustc)
            .arg(&source)
            .arg("-o")
            .arg(&self.executable)
            .output()
            .expect("compile the Codex probe fixture");
        assert!(
            compilation.status.success(),
            "{}",
            String::from_utf8_lossy(&compilation.stderr)
        );
    }
}

fn doctor(path: &Path, environment: &[(&str, &str)], json: bool) -> std::process::Output {
    let mut environment = Vec::from(environment);
    environment.push(("PATH", path.to_str().unwrap()));
    let mut arguments = vec!["runner", "doctor", "--check", CODEX_CHECK_ID];
    if json {
        arguments.push("--json");
    }
    run_with_env(&arguments, &environment)
}

fn doctor_json(path: &Path, environment: &[(&str, &str)]) -> std::process::Output {
    doctor(path, environment, true)
}

fn doctor_human(path: &Path, environment: &[(&str, &str)]) -> std::process::Output {
    doctor(path, environment, false)
}

fn report(output: &std::process::Output) -> serde_json::Value {
    serde_json::from_slice(&output.stdout).unwrap()
}

#[test]
fn doctor_reports_exact_codex_identity_without_credentials_or_native_configuration() {
    let codex_home = tempfile::tempdir().unwrap();
    let config = codex_home.path().join("config.toml");
    let native_config = b"model_provider = \"native-sentinel\"\n";
    fs::write(&config, native_config).unwrap();
    let fixture = CodexFixture::new("0.173.0", true, true);
    let unselected = CodexFixture::new("0.147.23", true, true);
    let path =
        std::env::join_paths([fixture.path_directory(), unselected.path_directory()]).unwrap();

    let output = doctor_json(
        Path::new(&path),
        &[
            ("CODEX_HOME", codex_home.path().to_str().unwrap()),
            ("OPENAI_API_KEY", "unique-openai-credential-sentinel"),
            ("CODEX_API_KEY", "unique-codex-credential-sentinel"),
            ("AWS_SECRET_ACCESS_KEY", "unique-aws-credential-sentinel"),
        ],
    );

    assert!(
        output.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stderr.is_empty());
    let report = report(&output);
    let check = &report["checks"][0];
    assert_eq!(check["id"], CODEX_CHECK_ID);
    assert_eq!(check["status"], "pass");
    assert_eq!(check["details"]["version"], "0.173.0");
    assert_eq!(check["details"]["profile"], "CodexAppServerV1");
    assert_eq!(check["details"]["supportedRange"], ">=0.147.0 <0.174.0");
    assert_eq!(check["details"]["qualificationVersion"], "0.173.0");
    assert_eq!(check["details"]["qualification"], "supported_range");
    assert_eq!(check["details"]["capabilities"], REQUIRED_CAPABILITIES);
    assert_eq!(
        Path::new(check["details"]["executablePath"].as_str().unwrap()),
        fs::canonicalize(&fixture.executable).unwrap()
    );
    for forbidden in [
        "unique-openai-credential-sentinel",
        "unique-codex-credential-sentinel",
        "unique-aws-credential-sentinel",
        "native-sentinel",
        codex_home.path().to_str().unwrap(),
    ] {
        assert!(!String::from_utf8_lossy(&output.stdout).contains(forbidden));
    }
    assert_eq!(fs::read(config).unwrap(), native_config);
    assert_eq!(fixture.recorded_probes(), CLOSED_PROBES);
    assert!(unselected.recorded_probes().is_empty());
}

#[test]
fn doctor_accepts_the_reviewed_codex_range_endpoints() {
    // The in-process installation unit test admits every reviewed minor line;
    // the command only needs to prove it reports the range's endpoints. The
    // upper endpoint is newer than the 0.173.0 anchor, so it is untested.
    for (version, qualification) in [("0.147.0", "supported_range"), ("0.173.999", "untested")] {
        let fixture = CodexFixture::new(version, true, true);
        let output = doctor_json(fixture.path_directory(), &[]);
        assert!(output.status.success(), "{version}");
        let check = &report(&output)["checks"][0];
        assert_eq!(check["status"], "pass", "{version}");
        assert_eq!(check["details"]["version"], version, "{version}");
        assert_eq!(
            check["details"]["qualification"], qualification,
            "{version}"
        );
        assert_eq!(fixture.recorded_probes(), CLOSED_PROBES, "{version}");
    }
}

#[test]
fn doctor_passes_a_newer_codex_as_untested_and_reports_qualification() {
    for version in ["0.173.1", "0.174.0", "1.0.0"] {
        let fixture = CodexFixture::new(version, true, true);
        let output = doctor_json(fixture.path_directory(), &[]);
        assert_eq!(output.status.code(), Some(0), "{version}");
        let check = &report(&output)["checks"][0];
        assert_eq!(check["status"], "pass", "{version}");
        assert_eq!(check["code"], "ok", "{version}");
        assert_eq!(check["details"]["version"], version, "{version}");
        assert_eq!(check["details"]["qualification"], "untested", "{version}");
        assert_eq!(check["details"]["qualificationVersion"], "0.173.0");
        assert_eq!(fixture.recorded_probes(), CLOSED_PROBES, "{version}");
    }
}

#[test]
fn doctor_accepts_the_older_codex_schema_fixture() {
    let fixture = CodexFixture::build("0.149.0", "older-0.149.0", None, true, None, None);

    let output = doctor_json(fixture.path_directory(), &[]);

    assert_eq!(output.status.code(), Some(0), "{:?}", report(&output));
    let check = &report(&output)["checks"][0];
    assert_eq!(check["code"], "ok");
    assert_eq!(check["details"]["capabilities"], REQUIRED_CAPABILITIES);
    assert_eq!(fixture.recorded_probes(), CLOSED_PROBES);
}

#[test]
fn doctor_isolates_the_environment_and_working_directory_of_both_codex_probes() {
    let fixture = CodexFixture::new("0.171.0", true, true);
    fixture.record_probe_context();
    let fixture_root = fixture.path_directory().canonicalize().unwrap();
    let caller = fixture_root.join("caller");
    fs::create_dir(&caller).unwrap();
    let isolated_directories = [
        ("HOME", "home"),
        ("CODEX_HOME", "codex-home"),
        ("XDG_CONFIG_HOME", "config"),
        ("XDG_CACHE_HOME", "cache"),
        ("XDG_DATA_HOME", "data"),
        ("XDG_STATE_HOME", "state"),
    ];

    let output = Command::new(crate::executable())
        .args(["runner", "doctor", "--check", CODEX_CHECK_ID, "--json"])
        .current_dir(&caller)
        .env_clear()
        .env("PATH", &fixture_root)
        .env("TMPDIR", &fixture_root)
        .envs(isolated_directories.map(|(name, _)| (name, &caller)))
        .env("FORCE_COLOR", "1")
        .env("NO_COLOR", "0")
        .env("CODEX_PROBE_TEST_SENTINEL", "caller only")
        .candidate_output()
        .expect("runner doctor should run");

    assert_eq!(output.status.code(), Some(0), "{:?}", report(&output));
    assert_eq!(report(&output)["checks"][0]["code"], "ok");
    assert_eq!(fixture.recorded_probes(), CLOSED_PROBES);
    for log in ["version.env", "schema.env"] {
        let snapshot = fs::read_to_string(fixture_root.join(log)).unwrap();
        let (cwd, environment) = snapshot.split_once('\n').unwrap();
        let cwd = Path::new(cwd);
        assert_eq!(cwd.file_name().unwrap(), "project", "{log}");
        let root = cwd.parent().unwrap();

        let mut expected = vec![
            format!("PATH={}", fixture_root.display()),
            "FORCE_COLOR=0".to_owned(),
            "NO_COLOR=1".to_owned(),
        ];
        expected.extend(
            isolated_directories.map(|(variable, directory)| {
                format!("{variable}={}", root.join(directory).display())
            }),
        );
        expected.sort_unstable();
        let mut observed = environment.lines().collect::<Vec<_>>();
        observed.sort_unstable();
        assert_eq!(observed, expected, "{log}");
    }
}

#[test]
fn doctor_does_not_fall_back_after_the_first_path_candidate_fails() {
    let incompatible = CodexFixture::new("0.146.99", true, true);
    let fallback = CodexFixture::new("0.173.0", true, true);
    let path =
        std::env::join_paths([incompatible.path_directory(), fallback.path_directory()]).unwrap();

    let output = doctor_json(Path::new(&path), &[]);

    assert_eq!(output.status.code(), Some(1));
    assert_eq!(
        report(&output)["checks"][0]["code"],
        "unsupported_codex_version"
    );
    assert_eq!(incompatible.recorded_probes(), b"--version\n");
    assert!(fallback.recorded_probes().is_empty());
}

#[test]
fn human_doctor_reports_codex_range_and_qualification_when_missing() {
    let missing = tempfile::tempdir().expect("missing Codex directory should be created");
    let human = doctor_human(missing.path(), &[]);
    let json = doctor_json(missing.path(), &[]);
    let report = report(&json);

    assert_eq!(human.status.code(), Some(1));
    assert_eq!(json.status.code(), Some(1));
    for (label, key) in [
        ("profile", "profile"),
        ("supported range", "supportedRange"),
        ("qualification version", "qualificationVersion"),
    ] {
        assert_human_doctor_detail_matches_json(&human, &report, label, key);
    }
    assert_ne!(
        report["checks"][0]["details"]["supportedRange"],
        report["checks"][0]["details"]["qualificationVersion"]
    );
}

#[test]
fn doctor_retains_probed_identity_when_schema_admission_fails() {
    let fixture = CodexFixture::new("0.147.23", false, true);

    let output = doctor_json(fixture.path_directory(), &[]);

    assert_eq!(output.status.code(), Some(1));
    let report = report(&output);
    let check = &report["checks"][0];
    assert_eq!(check["code"], "unsupported_codex_capability");
    let canonical = fs::canonicalize(&fixture.executable).unwrap();
    assert_eq!(
        (
            check["details"]["version"].as_str(),
            check["details"]["profile"].as_str(),
            check["details"]["executablePath"].as_str(),
        ),
        (
            Some("0.147.23"),
            Some("CodexAppServerV1"),
            canonical.to_str(),
        )
    );
}

#[test]
fn doctor_rejects_unsupported_and_malformed_codex_after_the_version_probe() {
    for (version, expected_code) in [
        ("0.146.999", "unsupported_codex_version"),
        ("0.146.0", "unsupported_codex_version"),
        ("0.99.0", "unsupported_codex_version"),
        ("0.147.0-rc.1", "malformed_codex_version"),
        ("0.147.0+build.1", "malformed_codex_version"),
        ("v0.147.0", "malformed_codex_version"),
        ("00.147.0", "malformed_codex_version"),
        ("0.147", "malformed_codex_version"),
        ("0.147.0 (Codex CLI)", "malformed_codex_version"),
    ] {
        let fixture = CodexFixture::new(version, true, true);
        let output = doctor_json(fixture.path_directory(), &[]);

        assert_eq!(output.status.code(), Some(1), "{version}");
        assert!(output.stderr.is_empty(), "{version}");
        assert_eq!(
            report(&output)["checks"][0]["code"],
            expected_code,
            "{version}"
        );
        assert_eq!(fixture.recorded_probes(), b"--version\n", "{version}");
    }
}

#[test]
fn doctor_rejects_incompatible_schemas_and_failing_capability_probes() {
    for (schema_compatible, capability_success, expected_code) in [
        (false, true, "unsupported_codex_capability"),
        (true, false, "unexecutable_codex_installation"),
    ] {
        let fixture = CodexFixture::new("0.154.0", schema_compatible, capability_success);
        let output = doctor_json(fixture.path_directory(), &[]);

        assert_eq!(output.status.code(), Some(1), "{expected_code}");
        assert!(output.stderr.is_empty(), "{expected_code}");
        assert_eq!(report(&output)["checks"][0]["code"], expected_code);
        assert_eq!(fixture.recorded_probes(), CLOSED_PROBES, "{expected_code}");
    }
}

#[test]
fn doctor_requires_sandbox_and_review_capabilities() {
    let params = "v2/ThreadStartParams.json";
    let response = "v2/ThreadStartResponse.json";
    let cases = [
        (params, "/definitions/SandboxMode/enum", "workspace-write"),
        (
            params,
            "/definitions/AskForApproval/oneOf/0/enum",
            "on-request",
        ),
        (params, "/definitions/ApprovalsReviewer/enum", "auto_review"),
        (params, "/properties", "approvalsReviewer"),
        (response, "/properties", "approvalsReviewer"),
        (
            response,
            "/definitions/SandboxPolicy/oneOf",
            "workspaceWrite",
        ),
    ];
    for (file, pointer, missing) in cases {
        let contents = fs::read(codex_schema_fixture("").join(file)).unwrap();
        let mut schema: Value = serde_json::from_slice(&contents).unwrap();
        let target = schema.pointer_mut(pointer).unwrap();
        if let Some(properties) = target.as_object_mut() {
            properties.remove(missing).unwrap();
        } else {
            let variants = target.as_array_mut().unwrap();
            let index = variants
                .iter()
                .position(|variant| {
                    let tag = variant.pointer("/properties/type/enum/0");
                    tag.unwrap_or(variant) == missing
                })
                .unwrap();
            variants.remove(index);
        }
        let contents = serde_json::to_string(&schema).unwrap();
        let fixture = CodexFixture::build("0.173.0", "", Some((file, &contents)), true, None, None);

        let output = doctor_json(fixture.path_directory(), &[]);

        assert_eq!(output.status.code(), Some(1), "{file} without {missing}");
        assert_eq!(
            report(&output)["checks"][0]["code"],
            "unsupported_codex_capability",
            "{file} without {missing}"
        );
        assert_eq!(fixture.recorded_probes(), CLOSED_PROBES);
    }
}
