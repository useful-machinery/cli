//! Recognizes a service Codex home and writes the separate API key home of an assignment.

use std::io;
use std::path::Path;

use zeroize::Zeroizing;

use super::cloud::GrantAccessToken;
use super::directory;
use super::{ServiceEnvironment, login_file_present};

pub(super) const DEFAULT_HOME: &str = ".codex";
pub(super) const AUTH_FILE: &str = "auth.json";
pub(super) const CONFIG_FILE: &str = "config.toml";
/// Uses file-based credentials in the assignment's Codex home.
pub(super) const CONFIG: &[u8] = b"cli_auth_credentials_store = \"file\"\n";
const AUTH_TEMPORARY_PREFIX: &str = ".useful-auth.json.tmp";
const CONFIG_TEMPORARY_PREFIX: &str = ".useful-config.toml.tmp";
/// Whether the service already has a Codex login of its own, which the
/// runner never replaces: it carries `CODEX_HOME`, or `auth.json` is present
/// in Codex's default home, `.codex` under `HOME`. The file is only looked
/// at, never opened; one the runner cannot tell is absent counts as present,
/// and a `HOME` that is unset or not absolute names none.
pub(crate) fn foreign_login(environment: &ServiceEnvironment) -> bool {
    environment.codex_home
        || environment
            .under_home(DEFAULT_HOME)
            .is_some_and(|home| login_file_present(&home.join(AUTH_FILE)))
}

/// Installs the key login in a home owned by the assignment holding the key.
pub(super) fn install_key_home(home: &Path, token: &GrantAccessToken) -> io::Result<()> {
    let key = std::str::from_utf8(token.as_bytes()).map_err(io::Error::other)?;
    let auth = Zeroizing::new(serde_json::to_vec(&std::collections::BTreeMap::from([(
        "OPENAI_API_KEY",
        key,
    )]))?);
    directory::ensure_private_directory(home)?;
    directory::write_file(&home.join(CONFIG_FILE), CONFIG, CONFIG_TEMPORARY_PREFIX)?;
    directory::write_file(&home.join(AUTH_FILE), &auth, AUTH_TEMPORARY_PREFIX)
}

#[cfg(test)]
mod tests;
