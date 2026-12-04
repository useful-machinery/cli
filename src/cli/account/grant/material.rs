//! Reading a Codex `auth.json` from a file or stream the member names, or from the private
//! home of a sign-in `useful` ran.

use std::path::Path;

use anyhow::bail;
use zeroize::Zeroizing;

use super::super::super::secret_file::{FileMode, SecretInput};

// The bounds Cloud enforces on material.
const CODEX_LOGIN: SecretInput = SecretInput {
    name: "Codex login",
    max_bytes: 32 * 1024,
    max_text: "32 KiB",
};

/// Reads a Codex `auth.json` to send byte for byte. Only its shape is checked: one JSON
/// object, as Cloud requires; its fields are never read. `mode` is checked for a file the
/// member names, not for one `codex login` wrote in the command's private home.
pub(in crate::cli) fn read_codex_login(
    path: &Path,
    mode: FileMode,
) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    let bytes = CODEX_LOGIN.read_with(path, mode)?;
    let object = bytes.iter().find(|byte| !byte.is_ascii_whitespace()) == Some(&b'{');
    // The parser's error can quote the input, so only the fact of failure is kept.
    if !object || serde_json::from_slice::<serde::de::IgnoredAny>(&bytes).is_err() {
        bail!("Codex login must be the JSON object of a Codex auth.json");
    }
    Ok(bytes)
}
