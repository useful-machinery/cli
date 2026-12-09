//! Detecting the Claude Code login the runner service already has.

use std::path::PathBuf;

use super::{ServiceEnvironment, login_file_present};

pub(super) const DEFAULT_HOME: &str = ".claude";
/// The file a `/login` keeps in Claude Code's configuration directory.
pub(super) const CREDENTIALS_FILE: &str = ".credentials.json";

/// Whether the service already has a Claude Code login of its own: it carries
/// `CLAUDE_CODE_OAUTH_TOKEN`, or a credentials file is present in Claude
/// Code's configuration directory (`CLAUDE_CONFIG_DIR`, else `.claude` under
/// `HOME`). The file is only looked at, never opened; one the runner cannot
/// tell is absent counts as present. A login kept only in an operating-system
/// credential store is not seen.
pub(crate) fn foreign_login(environment: &ServiceEnvironment) -> bool {
    if environment.claude_code_oauth_token {
        return true;
    }
    configuration_directory(environment)
        .is_some_and(|directory| login_file_present(&directory.join(CREDENTIALS_FILE)))
}

fn configuration_directory(environment: &ServiceEnvironment) -> Option<PathBuf> {
    match &environment.claude_config_dir {
        Some(directory) => Some(PathBuf::from(directory)).filter(|path| path.is_absolute()),
        None => environment.under_home(DEFAULT_HOME),
    }
}

#[cfg(test)]
mod tests;
