use std::fs;

use useful_execution::CLAUDE_CODE_OAUTH_TOKEN_VARIABLE;

use super::*;
use crate::agent_login::credential_source;
use crate::control_protocol::{AgentLoginProvider, CredentialMode, CredentialSource};

#[test]
fn the_hosts_claude_code_login_is_a_fallback_in_unset_and_host_modes() {
    let home = tempfile::tempdir().unwrap();
    let logged_in = home.path().join(".claude");
    fs::create_dir(&logged_in).unwrap();
    fs::write(logged_in.join(CREDENTIALS_FILE), "{}").unwrap();
    let unconfigured = tempfile::tempdir().unwrap();
    for (environment, has_login) in [
        (
            ServiceEnvironment::from_variables([("HOME", home.path().as_os_str())]),
            true,
        ),
        (
            ServiceEnvironment::from_variables([("CLAUDE_CONFIG_DIR", logged_in.as_os_str())]),
            true,
        ),
        (
            ServiceEnvironment::from_variables([(CLAUDE_CODE_OAUTH_TOKEN_VARIABLE, "host-token")]),
            true,
        ),
        (
            ServiceEnvironment::from_variables([
                ("HOME", home.path().as_os_str()),
                ("CLAUDE_CONFIG_DIR", unconfigured.path().as_os_str()),
            ]),
            false,
        ),
    ] {
        for mode in [
            None,
            Some(CredentialMode::Host),
            Some(CredentialMode::Cloud),
        ] {
            assert_eq!(
                credential_source(
                    AgentLoginProvider::ClaudeCode,
                    mode,
                    &environment,
                    None,
                    None
                ),
                (has_login && mode != Some(CredentialMode::Cloud))
                    .then_some(CredentialSource::Host),
            );
        }
    }
}
