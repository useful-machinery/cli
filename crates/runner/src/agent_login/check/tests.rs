use std::ffi::OsString;
use std::fs;
use std::os::unix::fs::PermissionsExt as _;

use useful_execution::CLAUDE_CODE_OAUTH_TOKEN_VARIABLE;

use super::*;

/// A process snapshot that carries the host's own Claude Code key, its
/// configuration directory and token, a GitHub token, `HOME` and one other
/// name.
fn process() -> EnvironmentSnapshot {
    EnvironmentSnapshot::new(
        [
            ("ANTHROPIC_API_KEY", "service-anthropic-key"),
            ("CLAUDE_CONFIG_DIR", "/service/claude"),
            (
                CLAUDE_CODE_OAUTH_TOKEN_VARIABLE,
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

#[test]
fn codex_checks_use_the_runners_home_and_apply_the_mode_to_other_names() {
    let state = tempfile::tempdir().unwrap();
    let directory = LoginDirectory::beside(&state.path().join("runner-state.json"));
    fs::create_dir_all(directory.codex_home()).unwrap();
    fs::write(codex::auth_path(&directory), b"{}").unwrap();
    let mut variables = process().variables().clone();
    variables.insert(CODEX_LOGIN_VARIABLE.into(), "/service/codex".into());
    let process = EnvironmentSnapshot::new(variables);
    for mode in [None, Some(CredentialMode::Cloud)] {
        let environment = checked_environment(&process, mode, &directory);
        assert_eq!(
            environment.variable(OsStr::new(CODEX_LOGIN_VARIABLE)),
            Some(directory.codex_home().as_os_str())
        );
        assert_eq!(
            environment.variable(OsStr::new("GH_TOKEN")),
            mode.is_none().then_some(OsStr::new("service-gh-token"))
        );
        assert_eq!(
            environment.variable(OsStr::new("SERVICE_OTHER")),
            Some(OsStr::new("kept"))
        );
    }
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

    let fixture = tempfile::tempdir().unwrap();
    let directory = LoginDirectory::beside(&fixture.path().join("runner-state.json"));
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
