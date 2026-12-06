//! Keeping a delivered Codex login as `auth.json` in a Codex home of the
//! runner's own and offering that home to assignments outside host mode as
//! `CODEX_HOME`. The service's own Codex home is never written.

use std::io;
use std::path::{Path, PathBuf};

use time::OffsetDateTime;
use zeroize::Zeroizing;

use super::cloud::{Delivery, GrantAccessToken};
use super::directory::{self, LoginDirectory};
use super::readiness::Installation;
use super::{FailureStage, InstallRefusal, ServiceEnvironment, login_file_present};
use crate::enrollment::read_private_document;

const AUTH_FILE: &str = "auth.json";
const CONFIG_FILE: &str = "config.toml";
/// The runner's Codex home's whole configuration: keep the login in
/// `auth.json`. The same bytes `useful account credential connect codex` gives the Codex it
/// signs in with.
const CONFIG: &[u8] = b"cli_auth_credentials_store = \"file\"\n";
const AUTH_TEMPORARY_PREFIX: &str = ".useful-auth.json.tmp";
const CONFIG_TEMPORARY_PREFIX: &str = ".useful-config.toml.tmp";
/// The prefixes of the temporary files the runner writes its Codex home
/// through.
const GENERATION_FILE: &str = ".useful-generation";
const GENERATION_TEMPORARY_PREFIX: &str = ".useful-generation.tmp";
pub(crate) const TEMPORARY_PREFIXES: [&str; 3] = [
    AUTH_TEMPORARY_PREFIX,
    CONFIG_TEMPORARY_PREFIX,
    GENERATION_TEMPORARY_PREFIX,
];
const LEGACY_MATERIAL_LIMIT: u64 = 32 * 1024;

/// Where the runner keeps a Codex login: `auth.json` in its Codex home.
pub(crate) fn auth_path(directory: &LoginDirectory, id: &str) -> Option<PathBuf> {
    Some(directory.codex_home(id)?.join(AUTH_FILE))
}

pub(super) fn legacy_auth_path(directory: &LoginDirectory) -> PathBuf {
    directory.legacy_codex_home().join(AUTH_FILE)
}

/// Whether the service already has a Codex login of its own, which the
/// runner never replaces: it carries `CODEX_HOME`, or `auth.json` is present
/// in Codex's default home, `.codex` under `HOME`. The file is only looked
/// at, never opened; one the runner cannot tell is absent counts as present,
/// and a `HOME` that is unset or not absolute names none. The runner then
/// neither keeps nor offers a Codex login. Its own Codex home is in its
/// agent-login directory, never under the service's `HOME`.
pub(crate) fn foreign_login(environment: &ServiceEnvironment) -> bool {
    environment.codex_home
        || environment
            .under_home(".codex")
            .is_some_and(|home| login_file_present(&home.join(AUTH_FILE)))
}

/// Keeps `delivery` as `auth.json` in the runner's Codex home, creating the
/// home with its `config.toml` as needed. `recorded` is what the readiness
/// document says the runner installed for Codex there; a generation older
/// than it is refused. Setup asks for no delivery of the generation it
/// installed while its file is there, so a login Codex has refreshed since
/// is never overwritten.
pub(crate) fn install_codex(
    directory: &LoginDirectory,
    recorded: Option<&Installation>,
    delivery: &Delivery,
    now: OffsetDateTime,
) -> Result<Installation, InstallRefusal> {
    let home = directory
        .codex_home(&delivery.agent_login_id)
        .ok_or_else(|| {
            InstallRefusal::failed(FailureStage::Directory, &io::ErrorKind::InvalidInput.into())
        })?;
    let target = home.join(AUTH_FILE);
    if let Some(installation) = recorded
        && installation.installed_path == target
        && installation.agent_login_id == delivery.agent_login_id
        && delivery.generation < installation.generation
    {
        return Err(InstallRefusal::StaleGeneration);
    }
    write_login(
        directory,
        &home,
        delivery.material.as_bytes(),
        delivery.generation,
    )?;
    Ok(Installation {
        agent_login_id: delivery.agent_login_id.clone(),
        generation: delivery.generation,
        installed_at: now,
        installed_path: target,
    })
}

fn write_login(
    directory: &LoginDirectory,
    home: &Path,
    material: &[u8],
    generation: u64,
) -> Result<(), InstallRefusal> {
    directory
        .prepare_codex_logins()
        .and_then(|()| directory::ensure_private_directory(home))
        .map_err(|error| InstallRefusal::failed(FailureStage::Directory, &error))?;
    let marker = home.join(GENERATION_FILE);
    // Invalidate the marker before replacing auth.json. If the runner stops in between,
    // the old readiness record cannot vouch for the newly written material.
    directory::remove_file(&marker)
        .and_then(|()| {
            directory::write_file(&home.join(CONFIG_FILE), CONFIG, CONFIG_TEMPORARY_PREFIX)
        })
        .and_then(|()| {
            directory::write_file(&home.join(AUTH_FILE), material, AUTH_TEMPORARY_PREFIX)
        })
        .and_then(|()| {
            directory::write_file(
                &marker,
                generation.to_string().as_bytes(),
                GENERATION_TEMPORARY_PREFIX,
            )
        })
        .map_err(|error| InstallRefusal::failed(FailureStage::Write, &error))
}

/// Copies the refreshed credential while the old record still vouches for it.
/// Setup removes the original only after persisting the new readiness record.
pub(super) fn migrate(
    directory: &LoginDirectory,
    mut installation: Installation,
) -> io::Result<Option<Installation>> {
    let legacy = legacy_auth_path(directory);
    if installation.installed_path != legacy
        || !directory::real_directory(directory.path())
        || !directory::real_directory(&directory.legacy_codex_home())
    {
        return Ok(None);
    }
    let bytes = match read_private_document(&legacy, LEGACY_MATERIAL_LIMIT).map_err(io::Error::from)
    {
        Ok(Some(bytes)) => bytes,
        Ok(None) => return Ok(None),
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::PermissionDenied | io::ErrorKind::InvalidData
            ) =>
        {
            return Ok(None);
        }
        Err(error) => return Err(error),
    };
    let bytes = Zeroizing::new(bytes);
    if bytes.iter().find(|byte| !byte.is_ascii_whitespace()) != Some(&b'{')
        || serde_json::from_slice::<serde::de::IgnoredAny>(&bytes).is_err()
    {
        return Ok(None);
    }
    let home = directory
        .codex_home(&installation.agent_login_id)
        .ok_or(io::ErrorKind::InvalidData)?;
    write_login(directory, &home, &bytes, installation.generation).map_err(
        |refusal| match refusal.failure().map(|failure| failure.cause) {
            Some(super::FailureCause::Io(kind)) => io::Error::from(kind),
            _ => io::ErrorKind::InvalidData.into(),
        },
    )?;
    installation.installed_path = home.join(AUTH_FILE);
    Ok(Some(installation))
}

pub(super) fn held_home(
    directory: &LoginDirectory,
    installation: &Installation,
) -> Option<PathBuf> {
    let home = directory.codex_home(&installation.agent_login_id)?;
    let auth = home.join(AUTH_FILE);
    if installation.installed_path != auth
        || !directory::real_directory(directory.path())
        || !directory::real_directory(&directory.codex_logins())
        || !directory::real_directory(&home)
        || !directory::holds_file(&auth)
    {
        return None;
    }
    let generation = read_private_document(&home.join(GENERATION_FILE), 20).ok()??;
    (generation == installation.generation.to_string().as_bytes()).then_some(home)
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
