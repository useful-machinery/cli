use std::fs;
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _, PermissionsExt as _};

use super::*;

const RUNNERS_TOKEN: &str = "sk-ant-oat01-the-runners-claude-code-token";

/// A process snapshot that carries the host's own Claude Code key, its
/// configuration directory and token, a GitHub token, `HOME` and one other
/// name.
fn process() -> EnvironmentSnapshot {
    EnvironmentSnapshot::new(
        [
            ("ANTHROPIC_API_KEY", "service-anthropic-key"),
            ("CLAUDE_CONFIG_DIR", "/service/claude"),
            (
                CLAUDE_CODE_LOGIN_VARIABLE,
                "sk-ant-oat01-the-services-own-token",
            ),
            ("GH_TOKEN", "service-gh-token"),
            ("CLAUDE_CODE_USE_BEDROCK", "1"),
            ("CLAUDE_CODE_USE_VERTEX", "1"),
            ("AWS_REGION", "us-east-1"),
            ("HOME", "/service/home"),
            ("SERVICE_OTHER", "kept"),
        ]
        .map(|(name, value)| (OsString::from(name), OsString::from(value))),
    )
}

/// The runner's agent-login directory in a fresh private state directory,
/// keeping `RUNNERS_TOKEN` as its Claude Code token, as setup leaves it.
fn keeping_the_runners_token() -> (tempfile::TempDir, LoginDirectory) {
    let state = tempfile::tempdir().unwrap();
    let directory = LoginDirectory::beside(&state.path().join("runner-state.json"));
    fs::DirBuilder::new()
        .mode(0o700)
        .create(directory.path())
        .unwrap();
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(directory.claude_code_token())
        .unwrap();
    std::io::Write::write_all(&mut file, RUNNERS_TOKEN.as_bytes()).unwrap();
    (state, directory)
}

fn value<'a>(environment: &'a EnvironmentSnapshot, name: &str) -> Option<&'a OsStr> {
    environment.variable(OsStr::new(name))
}

#[test]
fn a_check_made_under_cloud_runs_with_the_runners_login_and_without_the_blocked_names() {
    let (_state, directory) = keeping_the_runners_token();

    let environment = checked_environment(
        &process(),
        Some(CredentialMode::Cloud),
        &directory,
        CLAUDE_CODE_LOGIN_VARIABLE,
        claude_code::offered_token,
    );

    assert_eq!(
        value(&environment, CLAUDE_CODE_LOGIN_VARIABLE),
        Some(OsStr::new(RUNNERS_TOKEN))
    );
    for name in ["ANTHROPIC_API_KEY", "CLAUDE_CONFIG_DIR", "GH_TOKEN"] {
        assert_eq!(value(&environment, name), None, "{name}");
    }
    assert_eq!(
        value(&environment, "HOME"),
        Some(OsStr::new("/service/home"))
    );
    assert_eq!(
        value(&environment, "SERVICE_OTHER"),
        Some(OsStr::new("kept"))
    );
    assert_eq!(value(&environment, "CLAUDE_CODE_USE_BEDROCK"), None);
    assert_eq!(value(&environment, "CLAUDE_CODE_USE_VERTEX"), None);
    assert_eq!(environment.variables().len(), 4);
}

#[test]
fn a_check_made_under_no_mode_uses_the_runners_login_and_keeps_other_names() {
    let (_state, directory) = keeping_the_runners_token();
    let process = process();

    let environment = checked_environment(
        &process,
        None,
        &directory,
        CLAUDE_CODE_LOGIN_VARIABLE,
        claude_code::offered_token,
    );

    let mut expected = process.variables().clone();
    expected.insert(CLAUDE_CODE_LOGIN_VARIABLE.into(), RUNNERS_TOKEN.into());
    expected.remove(OsStr::new("CLAUDE_CODE_USE_BEDROCK"));
    expected.remove(OsStr::new("CLAUDE_CODE_USE_VERTEX"));
    assert_eq!(environment.variables(), &expected);
}

#[test]
fn a_declared_bedrock_check_uses_its_host_configuration_without_another_login() {
    #[derive(Clone)]
    struct CheckClock;

    impl CoordinatorClock for CheckClock {
        type Instant = Duration;

        fn now(&mut self) -> Duration {
            Duration::ZERO
        }

        #[expect(
            clippy::disallowed_methods,
            reason = "the stand-in's check clock supplies its deadline"
        )]
        async fn wait_until(&self, deadline: Duration) {
            tokio::time::sleep(deadline).await;
        }
    }

    let (_state, directory) = keeping_the_runners_token();
    let fixture = tempfile::tempdir().unwrap();
    let script = fixture.path().join("claude");
    let capture = fixture.path().join("environment");
    fs::write(
        &script,
        r#"#!/bin/sh
printf '%s\n' "${CLAUDE_CODE_USE_BEDROCK-unset}" "${AWS_REGION-unset}" \
  "${CLAUDE_CODE_USE_VERTEX-unset}" "${CLAUDE_CODE_OAUTH_TOKEN-unset}" \
  "${ANTHROPIC_API_KEY-unset}" "${ANTHROPIC_FOUNDRY_API_KEY-unset}" > "$CHECK_CAPTURE"
exit 1
"#,
    )
    .unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o700)).unwrap();
    let mut variables = process().variables().clone();
    variables.insert("HOME".into(), fixture.path().into());
    variables.insert("CHECK_CAPTURE".into(), capture.clone().into());
    variables.insert(
        "ANTHROPIC_FOUNDRY_API_KEY".into(),
        "service-foundry-key".into(),
    );
    let check = ProgramLoginCheck {
        claude_code: Some(ValidatedClaudeCodeInstallation::fixture(script)),
        codex: None,
        process: EnvironmentSnapshot::new(variables),
        directory,
        client_version: Arc::from("test"),
        clock: CheckClock,
    };
    let _outcome = check.check_declaration(ClaudeCodeCloudProvider::Bedrock);
    assert_eq!(
        fs::read_to_string(capture).unwrap(),
        "1\nus-east-1\nunset\nunset\nunset\nunset\n"
    );
}
