//! The readiness document, `.runner-agent-logins.json` beside the runner state
//! (`runner-credentials-v3`): each provider's readiness and the record of what the runner
//! installed. It holds no login material. A missing document means the runner has installed
//! nothing. An entry for a provider this build does not know, which a newer `useful` may have
//! written, is kept as it was read. Beside an install, a coding agent's entry records how the
//! provider answered the login's last use. Each OAuth provider's entry records what the last
//! assignment the runner admitted was issued, the run of that assignment and, once it has ended,
//! when: never the token or the path of its file. One the runner has asked for no token of, the
//! host's own provider's included, is written as `not_delivered`, which is how a document written
//! before these entries lists all three. Whether a provider was selected, which an earlier
//! `useful` wrote on its entry, is read and dropped: no provider is selected, and no entry this
//! build writes, one it keeps as read included, carries it. Each entry may also record where the
//! provider's credential comes from, `host` or `credential`, or for `github` `org_integration`: a coding
//! agent's as each pass settles it, an OAuth provider's as the admission of its run did, and only
//! beside that run.

use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use useful_execution::ClaudeCodeCloudProvider;

use super::cloud::Issuer;
use crate::control_protocol::{
    AgentLoginProvider, AgentLoginReadiness, AgentLoginState, CredentialSource,
    DeclarationReadiness, DeclarationState, EarlierSelection, ProviderReadiness, SignInReadiness,
    valid_declaration_readiness, valid_sign_in_readiness,
};
use crate::enrollment::{parse_rfc3339, present, read_private_document, write_private_json};

/// The document's file name in the directory of `runnerStatePath`.
pub(crate) const READINESS_FILE: &str = ".runner-agent-logins.json";
/// The prefix of the temporary files the document is written through, its
/// own so a pass can remove what a killed write left without touching
/// enrollment's.
pub(crate) const TEMPORARY_PREFIX: &str = ".runner-agent-logins.json.tmp";
const READINESS_LIMIT: u64 = 128 * 1024;
/// The most entries the document holds (the schema's `maxItems`).
const ENTRY_LIMIT: usize = 16;

/// The OAuth providers, in the order the document lists them and the runner
/// asks for their grant tokens.
pub(crate) fn brokered_providers() -> impl Iterator<Item = AgentLoginProvider> {
    AgentLoginProvider::ALL
        .into_iter()
        .filter(|provider| provider.is_brokered())
}

/// Where the readiness document of the runner whose protected state is at
/// `runner_state_path` lives.
pub(crate) fn readiness_path(runner_state_path: &Path) -> PathBuf {
    runner_state_path.with_file_name(READINESS_FILE)
}

/// What the runner records about agent logins.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ReadinessDocument {
    pub(crate) updated_at: OffsetDateTime,
    /// One entry for each installable provider the runner has set up, at
    /// most one per provider.
    pub(crate) logins: Vec<LoginReadiness>,
    /// The entries the agent-login setup carries from one document to the
    /// next without reading them: those of providers this build does not
    /// know, as they were read, kept for the build that wrote them, then each
    /// OAuth provider's, which `grant` reads and `record_grant` replaces.
    pub(crate) unknown: Vec<KeptEntry>,
    pub(crate) declarations: Vec<HostDeclarationReadiness>,
    pub(crate) sign_ins: Vec<SignInReadiness>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct HostDeclarationReadiness {
    pub(crate) id: String,
    pub(crate) cloud_provider: ClaudeCodeCloudProvider,
    pub(crate) state: DeclarationState,
    pub(crate) last_use: Option<LastUse>,
}

impl HostDeclarationReadiness {
    fn to_wire(&self) -> Option<DeclarationReadiness> {
        Some(DeclarationReadiness {
            id: self.id.clone(),
            cloud_provider: self.cloud_provider,
            state: self.state,
            last_use: self.last_use.map(|last_use| last_use.outcome),
            last_use_at: self
                .last_use
                .map(|last_use| format_time(last_use.at))
                .transpose()
                .ok()?,
        })
    }

    fn from_wire(entry: DeclarationReadiness) -> Option<Self> {
        let last_use = match (entry.last_use, entry.last_use_at) {
            (None, None) => None,
            (Some(outcome), Some(at)) => Some(LastUse {
                outcome,
                at: parse_rfc3339(&at)?,
                resets_at: None,
            }),
            _ => return None,
        };
        Some(Self {
            id: entry.id,
            cloud_provider: entry.cloud_provider,
            state: entry.state,
            last_use,
        })
    }
}

/// An entry the agent-login setup carries without reading it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum KeptEntry {
    /// An entry for a provider this build does not know, kept verbatim.
    Unknown(UnknownEntry),
    /// An OAuth provider's entry.
    Grant(GrantReadiness),
}

/// An entry for a provider this build does not know, kept verbatim.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct UnknownEntry(WireEntry);

/// What the last assignment the runner admitted was issued for an OAuth
/// provider. The entry outlives the assignment, and is marked ended when it
/// ends; the token and its file do not, and neither is recorded here.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct GrantReadiness {
    /// `github`, `gitlab` or `linear`.
    pub(crate) provider: AgentLoginProvider,
    /// Any state but `foreign_login` and `stale_generation`.
    pub(crate) state: AgentLoginState,
    pub(crate) checked_at: Option<OffsetDateTime>,
    /// What the token was issued under, exactly when `delivered`.
    pub(crate) issued: Option<IssuedGrant>,
    /// The `run_` ID of the assignment the entry was recorded for; `None`
    /// for one recorded before runs were. Only beside a check time.
    pub(crate) run_id: Option<String>,
    /// When that assignment ended on this runner, by the setup's clock;
    /// `None` while it runs. Only beside a check time.
    pub(crate) ended_at: Option<OffsetDateTime>,
    /// Where the provider's credential came from for that assignment, as its
    /// admission settled it; only beside its run.
    pub(crate) source: Option<CredentialSource>,
}

/// What a `delivered` OAuth provider's token was issued under: a grant, or for
/// `github` a connection authorization.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct IssuedGrant {
    /// The grant or the connection authorization, by its ID.
    pub(crate) issuer: Issuer,
    /// The generation the token belongs to, at least 1.
    pub(crate) generation: u64,
    /// When the token expires.
    pub(crate) expires_at: OffsetDateTime,
}

impl GrantReadiness {
    /// Whether the entry is one the document holds: an OAuth provider, a
    /// state its entry holds, what issued the token exactly when `delivered`, a
    /// grant or, on `github`'s entry alone, a connection authorization,
    /// `source` `org_integration` on `github`'s entry alone, and a run and an
    /// end only beside a check time. The source and the kind of the issuer
    /// are not tied: a switch during the run records the new issuer beside
    /// the admission's source.
    fn valid(&self) -> bool {
        let github = self.provider == AgentLoginProvider::Github;
        self.provider.is_brokered()
            && self.state.held_by_grant()
            && self.issued.is_some() == (self.state == AgentLoginState::Ready)
            && self.issued.as_ref().is_none_or(|issued| {
                issued.generation >= 1
                    && issued.issuer.valid()
                    && match issued.issuer {
                        Issuer::Grant(_) => true,
                        Issuer::ConnectionAuthorization(_) => github,
                        Issuer::IntegrationToken(_) => false,
                    }
            })
            && self
                .run_id
                .as_deref()
                .is_none_or(|run_id| useful_support::valid_typed_id(run_id, "run_"))
            && (self.checked_at.is_some() || (self.run_id.is_none() && self.ended_at.is_none()))
            && (self.source.is_none() || self.run_id.is_some())
            && (github || self.source != Some(CredentialSource::OrgIntegration))
    }

    /// Marks the entry ended at `at` when it has a check time and no
    /// end, changing nothing else; answers whether it did.
    fn end(&mut self, at: OffsetDateTime) -> bool {
        let ending = self.checked_at.is_some() && self.ended_at.is_none();
        if ending {
            self.ended_at = Some(at);
        }
        ending
    }

    fn to_wire(&self) -> Option<WireEntry> {
        if !self.valid() {
            return None;
        }
        let issued = self.issued.as_ref();
        Some(WireEntry {
            provider: self.provider.as_str().to_owned(),
            state: EntryState::Login(self.state),
            credential_id: issued
                .and_then(|issued| issued.issuer.grant_id())
                .map(str::to_owned),
            authorization_id: issued
                .and_then(|issued| issued.issuer.connection_authorization_id())
                .map(str::to_owned),
            generation: issued.map(|issued| issued.generation),
            expires_at: issued
                .map(|issued| format_time(issued.expires_at))
                .transpose()
                .ok()?,
            checked_at: self.checked_at.map(format_time).transpose().ok()?,
            run_id: self.run_id.clone(),
            ended_at: self.ended_at.map(format_time).transpose().ok()?,
            source: self.source,
            ..WireEntry::bare(self.provider)
        })
    }

    /// The OAuth provider's entry `entry` records; `None` for one the
    /// document does not admit. A `not_delivered` entry with no grant and
    /// none of a check time, a run or an end, as every document written
    /// before these entries lists, records nothing. Whether the provider was
    /// selected, which an earlier `useful` wrote, is not read.
    fn from_wire(provider: AgentLoginProvider, entry: WireEntry) -> Option<Option<Self>> {
        let EntryState::Login(state) = entry.state else {
            return None;
        };
        if entry.installed_at.is_some()
            || entry.installed_path.is_some()
            || entry.last_use.is_some()
            || entry.last_use_at.is_some()
            || entry.resets_at.is_some()
        {
            return None;
        }
        // The member names the issuer's kind; `valid` checks its form.
        let issuer = match (entry.credential_id, entry.authorization_id) {
            (None, None) => None,
            (Some(grant_id), None) => Some(Issuer::Grant(grant_id)),
            (None, Some(authorization_id)) => {
                Some(Issuer::ConnectionAuthorization(authorization_id))
            }
            (Some(_), Some(_)) => return None,
        };
        let issued = match (issuer, entry.generation, entry.expires_at) {
            (None, None, None) => None,
            (Some(issuer), Some(generation), Some(expires_at)) => Some(IssuedGrant {
                issuer,
                generation,
                expires_at: parse_rfc3339(&expires_at)?,
            }),
            _ => return None,
        };
        let checked_at = match entry.checked_at.as_deref() {
            Some(checked_at) => Some(parse_rfc3339(checked_at)?),
            None => None,
        };
        let ended_at = match entry.ended_at.as_deref() {
            Some(ended_at) => Some(parse_rfc3339(ended_at)?),
            None => None,
        };
        if state == AgentLoginState::NotDelivered
            && issued.is_none()
            && checked_at.is_none()
            && entry.run_id.is_none()
            && ended_at.is_none()
            && entry.source.is_none()
        {
            return Some(None);
        }
        let grant = Self {
            provider,
            state,
            checked_at,
            issued,
            run_id: entry.run_id,
            ended_at,
            source: entry.source,
        };
        grant.valid().then_some(Some(grant))
    }
}

/// One installable provider's readiness.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct LoginReadiness {
    pub(crate) provider: AgentLoginProvider,
    pub(crate) state: AgentLoginState,
    pub(crate) checked_at: Option<OffsetDateTime>,
    pub(crate) login: Option<RecordedLogin>,
    /// How the provider answered the last use of the login installed, and
    /// when; only ever beside an install.
    pub(crate) last_use: Option<LastUse>,
    /// Where the coding agent's login comes from, as the pass that wrote the
    /// entry settled it.
    pub(crate) source: Option<CredentialSource>,
}

/// How the provider answered an agent step that received the login's
/// variable, as the control socket also reports it.
pub(crate) use crate::control_protocol::AgentLoginUse as UseOutcome;

/// The last use of an installed login: how the provider answered it, and
/// when the runner noted it and the reported reset of a usage limit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct LastUse {
    pub(crate) outcome: UseOutcome,
    pub(crate) at: OffsetDateTime,
    pub(crate) resets_at: Option<OffsetDateTime>,
}

/// The agent login an entry concerns.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum RecordedLogin {
    /// A login the runner installed and has not removed.
    Installed(Installation),
    /// A login Cloud named that the runner does not hold, by its ID.
    Named(String),
}

/// What the runner installed for a provider: the record that vouches for the
/// file at `installed_path` and only there.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Installation {
    pub(crate) agent_login_id: String,
    pub(crate) generation: u64,
    pub(crate) installed_at: OffsetDateTime,
    pub(crate) installed_path: PathBuf,
}

impl LoginReadiness {
    pub(crate) fn installation(&self) -> Option<&Installation> {
        match &self.login {
            Some(RecordedLogin::Installed(installation)) => Some(installation),
            Some(RecordedLogin::Named(_)) | None => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ReadinessError {
    /// The document exists but could not be read: `PermissionDenied` when it
    /// is not a private file of the effective user, `InvalidData` when it is
    /// over its size bound.
    Unreadable(io::ErrorKind),
    /// The document is not a valid credential readiness document.
    Invalid,
    /// The document could not be replaced durably: `PermissionDenied` when
    /// what is at its path is not a private file of the effective user,
    /// `InvalidData` when the record cannot be written as the document.
    WriteFailed(io::ErrorKind),
}

impl ReadinessError {
    /// Whether a load failed because what is at the path is not the runner's
    /// document (not its private file, over its bound, or not a valid
    /// document), which a setup replaces. Any other I/O failure says nothing
    /// about the document, which stays.
    pub(crate) const fn replaceable(self) -> bool {
        matches!(
            self,
            Self::Invalid
                | Self::Unreadable(io::ErrorKind::PermissionDenied | io::ErrorKind::InvalidData)
        )
    }

    /// The kind of I/O failure the error is; an invalid document is
    /// `InvalidData`.
    pub(crate) const fn kind(self) -> io::ErrorKind {
        match self {
            Self::Unreadable(kind) | Self::WriteFailed(kind) => kind,
            Self::Invalid => io::ErrorKind::InvalidData,
        }
    }
}

impl ReadinessDocument {
    /// The installable provider's entry, if the runner recorded one.
    pub(crate) fn login(&self, provider: AgentLoginProvider) -> Option<&LoginReadiness> {
        self.logins.iter().find(|login| login.provider == provider)
    }

    /// The OAuth provider's entry, if the runner recorded
    /// one.
    pub(crate) fn grant(&self, provider: AgentLoginProvider) -> Option<&GrantReadiness> {
        self.unknown.iter().find_map(|kept| match kept {
            KeptEntry::Grant(grant) if grant.provider == provider => Some(grant),
            KeptEntry::Grant(_) | KeptEntry::Unknown(_) => None,
        })
    }

    /// Marks ended at `at` each OAuth provider's entry that has a check time
    /// and no end, changing nothing else of it; answers whether it marked
    /// one.
    pub(crate) fn end_grants(&mut self, at: OffsetDateTime) -> bool {
        self.unknown
            .iter_mut()
            .fold(false, |ended, kept| match kept {
                KeptEntry::Grant(grant) => grant.end(at) || ended,
                KeptEntry::Unknown(_) => ended,
            })
    }

    /// Records `grant` as its provider's entry, in place of the one recorded
    /// before.
    pub(crate) fn record_grant(&mut self, grant: GrantReadiness) {
        self.unknown.retain(
            |kept| !matches!(kept, KeptEntry::Grant(kept) if kept.provider == grant.provider),
        );
        self.unknown.push(KeptEntry::Grant(grant));
        self.unknown.sort_by_key(KeptEntry::position);
    }

    /// Reads the document; `None` when there is none. An entry for a provider
    /// this build does not know is kept in `unknown`. Earlier versions are
    /// migrated in memory so the next write records them as version 3.
    pub(crate) fn load(path: &Path) -> Result<Option<Self>, ReadinessError> {
        let Some(bytes) = read_private_document(path, READINESS_LIMIT)
            .map_err(|failure| ReadinessError::Unreadable(io::Error::from(failure).kind()))?
        else {
            return Ok(None);
        };
        let wire = match serde_json::from_slice::<WireDocument>(&bytes) {
            Ok(wire) if wire.schema_version != 1 => Some(wire),
            _ => migrate_version_one(&bytes),
        };
        wire.and_then(Self::from_wire)
            .map(Some)
            .ok_or(ReadinessError::Invalid)
    }

    /// Replaces the document atomically as a private file beside the runner
    /// state.
    pub(crate) fn write(&self, path: &Path) -> Result<(), ReadinessError> {
        let wire = self
            .to_wire()
            .ok_or(ReadinessError::WriteFailed(io::ErrorKind::InvalidData))?;
        write_private_json(path, &wire, TEMPORARY_PREFIX)
            .map_err(|error| ReadinessError::WriteFailed(error.kind()))
    }

    /// The readiness as the control socket returns it: the document without
    /// the path of any install or the entries of providers this build does
    /// not know. An OAuth provider's entry is reported as recorded.
    pub(crate) fn reported(&self) -> Option<AgentLoginReadiness> {
        let wire = self.to_wire()?;
        Some(AgentLoginReadiness {
            updated_at: wire.updated_at,
            providers: wire
                .providers
                .into_iter()
                .filter_map(WireEntry::reported)
                .collect(),
            declarations: wire.declarations,
            sign_ins: wire.sign_ins?,
        })
    }

    fn to_wire(&self) -> Option<WireDocument> {
        let mut providers = Vec::with_capacity(self.unknown.len() + AgentLoginProvider::ALL.len());
        // Each entry stands in its own place: a login's for an installable
        // provider, a grant's for an OAuth one. A coding agent's source is
        // `host` or `credential`.
        if self.logins.iter().any(|login| {
            login.provider.is_brokered()
                || !login.state.held_by_login()
                || login.source == Some(CredentialSource::OrgIntegration)
        }) || self.unknown.iter().any(|kept| match kept {
            KeptEntry::Grant(grant) => !grant.provider.is_brokered(),
            KeptEntry::Unknown(_) => false,
        }) {
            return None;
        }
        for login in &self.logins {
            let installation = login.installation();
            // A last use is recorded only beside the install it concerns.
            let last_use = installation.and(login.last_use);
            providers.push(WireEntry {
                state: EntryState::Login(login.state),
                credential_id: login.login.as_ref().map(|recorded| match recorded {
                    RecordedLogin::Installed(installation) => installation.agent_login_id.clone(),
                    RecordedLogin::Named(agent_login_id) => agent_login_id.clone(),
                }),
                generation: installation.map(|installation| installation.generation),
                checked_at: login.checked_at.map(format_time).transpose().ok()?,
                installed_at: installation
                    .map(|installation| format_time(installation.installed_at))
                    .transpose()
                    .ok()?,
                installed_path: installation
                    .map(|installation| {
                        installation
                            .installed_path
                            .to_str()
                            .map(str::to_owned)
                            .ok_or(())
                    })
                    .transpose()
                    .ok()?,
                last_use: last_use.map(|last_use| last_use.outcome),
                last_use_at: last_use
                    .map(|last_use| format_time(last_use.at))
                    .transpose()
                    .ok()?,
                resets_at: last_use
                    .filter(|last_use| last_use.outcome == UseOutcome::Exhausted)
                    .and_then(|last_use| last_use.resets_at)
                    .map(format_time)
                    .transpose()
                    .ok()?,
                source: login.source,
                ..WireEntry::bare(login.provider)
            });
        }
        providers.extend(self.unknown.iter().filter_map(|kept| match kept {
            KeptEntry::Unknown(UnknownEntry(entry)) => Some(entry.clone()),
            KeptEntry::Grant(_) => None,
        }));
        for provider in brokered_providers() {
            providers.push(match self.grant(provider) {
                Some(grant) => grant.to_wire()?,
                None => WireEntry::bare(provider),
            });
        }
        if !valid_sign_in_readiness(&self.sign_ins) {
            return None;
        }
        Some(WireDocument {
            schema_version: 3,
            updated_at: format_time(self.updated_at).ok()?,
            providers,
            declarations: self
                .declarations
                .iter()
                .map(HostDeclarationReadiness::to_wire)
                .collect::<Option<_>>()?,
            sign_ins: Some(self.sign_ins.clone()),
        })
    }

    fn from_wire(wire: WireDocument) -> Option<Self> {
        let sign_ins = match (wire.schema_version, wire.sign_ins) {
            (2, None) => Vec::new(),
            (3, Some(entries)) if valid_sign_in_readiness(&entries) => entries,
            _ => return None,
        };
        if !valid_declaration_readiness(&wire.declarations) {
            return None;
        }
        let mut logins: Vec<LoginReadiness> = Vec::new();
        let mut unknown: Vec<UnknownEntry> = Vec::new();
        let mut brokered: Vec<AgentLoginProvider> = Vec::new();
        let mut grants: Vec<GrantReadiness> = Vec::new();
        for entry in wire.providers {
            // Older runners recorded a delivered Claude Code token here.
            // Drop that entry when rewriting readiness.
            if entry.provider == AgentLoginProvider::ClaudeCode.as_str() {
                continue;
            }
            if let Some(provider) =
                AgentLoginProvider::named(&entry.provider).filter(|provider| provider.is_brokered())
            {
                if brokered.contains(&provider) {
                    return None;
                }
                brokered.push(provider);
                grants.extend(GrantReadiness::from_wire(provider, entry)?);
            } else if let Some(provider) = AgentLoginProvider::installable(&entry.provider) {
                let EntryState::Login(state) = entry.state else {
                    return None;
                };
                if !state.held_by_login() {
                    return None;
                }
                if logins.iter().any(|login| login.provider == provider) {
                    return None;
                }
                let Recorded {
                    checked_at,
                    login,
                    last_use,
                    source,
                } = recorded_from_wire(entry)?;
                logins.push(LoginReadiness {
                    provider,
                    state,
                    checked_at,
                    login,
                    last_use,
                    source,
                });
            } else {
                // Kept only as the schema admits it, so the document this
                // build writes back is one the schema accepts.
                if !wire_name(&entry.provider)
                    || !wire_name(entry.state.as_str())
                    || unknown
                        .iter()
                        .any(|UnknownEntry(kept)| kept.provider == entry.provider)
                {
                    return None;
                }
                recorded_from_wire(entry.clone())?;
                unknown.push(UnknownEntry(entry));
            }
        }
        if unknown.len() + AgentLoginProvider::ALL.len() > ENTRY_LIMIT {
            return None;
        }
        let mut document = Self {
            updated_at: parse_rfc3339(&wire.updated_at)?,
            logins,
            unknown: unknown.into_iter().map(KeptEntry::Unknown).collect(),
            declarations: wire
                .declarations
                .into_iter()
                .map(HostDeclarationReadiness::from_wire)
                .collect::<Option<_>>()?,
            sign_ins,
        };
        for grant in grants {
            document.record_grant(grant);
        }
        Some(document)
    }
}

/// Translate the old local vocabulary before decoding and validating it as
/// current readiness. Reject duplicate JSON members before normalizing names.
fn migrate_version_one(bytes: &[u8]) -> Option<WireDocument> {
    let mut document = useful_support::strict_json_from_slice(bytes).ok()?;
    if document["schemaVersion"].as_u64() != Some(1) {
        return None;
    }
    for entry in document["providers"].as_array_mut()? {
        let entry = entry.as_object_mut()?;
        if entry.contains_key("credentialId") || entry.contains_key("authorizationId") {
            return None;
        }
        let provider = entry
            .get("provider")
            .and_then(serde_json::Value::as_str)
            .and_then(AgentLoginProvider::named);
        let old_identity = if provider.is_some_and(AgentLoginProvider::is_brokered) {
            "grantId"
        } else {
            "agentLoginId"
        };
        for (old, new) in [
            (old_identity, "credentialId"),
            ("connectionAuthorizationId", "authorizationId"),
        ] {
            if let Some(value) = entry.remove(old) {
                entry.insert(new.to_owned(), value);
            }
        }
        let state = entry.get_mut("state")?;
        match state.as_str()? {
            "ready" => *state = AgentLoginState::Ready.as_str().into(),
            "reconnect_required" => *state = AgentLoginState::NeedsAttention.as_str().into(),
            "delivered" | "needs_attention" if provider.is_some() => return None,
            _ => {}
        }
        if let Some(source) = entry.get_mut("source") {
            match source.as_str() {
                Some("grant") => *source = CredentialSource::Credential.as_str().into(),
                Some("org_connection") => {
                    *source = CredentialSource::OrgIntegration.as_str().into()
                }
                Some("credential" | "org_integration") => return None,
                _ => {}
            }
        }
    }
    document["schemaVersion"] = 2.into();
    serde_json::from_value(document).ok()
}

/// Whether `name` is a provider or state name as the schema admits one
/// (`^[a-z][a-z0-9_]{0,63}$`).
fn wire_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    name.len() <= 64
        && bytes.next().is_some_and(|first| first.is_ascii_lowercase())
        && bytes.all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
}

/// What an installable entry records besides its provider and state.
struct Recorded {
    checked_at: Option<OffsetDateTime>,
    login: Option<RecordedLogin>,
    last_use: Option<LastUse>,
    source: Option<CredentialSource>,
}

/// An installable entry's check time, the agent login it records, only
/// beside an install its last use, and its source, `host` or `credential`.
fn recorded_from_wire(entry: WireEntry) -> Option<Recorded> {
    if entry
        .credential_id
        .as_deref()
        .is_some_and(|id| !useful_support::valid_typed_id(id, "agl_"))
        || entry.authorization_id.is_some()
        || entry.source == Some(CredentialSource::OrgIntegration)
        || entry.expires_at.is_some()
        || entry.run_id.is_some()
        || entry.ended_at.is_some()
    {
        return None;
    }
    let login = match (
        entry.credential_id,
        entry.generation,
        entry.installed_at,
        entry.installed_path,
    ) {
        (None, None, None, None) => None,
        (Some(agent_login_id), None, None, None) => Some(RecordedLogin::Named(agent_login_id)),
        (Some(agent_login_id), Some(generation), Some(installed_at), Some(installed_path)) => {
            let installed_path = PathBuf::from(installed_path);
            if generation == 0 || !installed_path.is_absolute() {
                return None;
            }
            Some(RecordedLogin::Installed(Installation {
                agent_login_id,
                generation,
                installed_at: parse_rfc3339(&installed_at)?,
                installed_path,
            }))
        }
        _ => return None,
    };
    let checked_at = match entry.checked_at.as_deref() {
        Some(checked_at) => Some(parse_rfc3339(checked_at)?),
        None => None,
    };
    let resets_at = match (entry.last_use, entry.resets_at.as_deref()) {
        (_, None) => None,
        (Some(UseOutcome::Exhausted), Some(at)) => Some(parse_rfc3339(at)?),
        _ => return None,
    };
    let last_use = match (entry.last_use, entry.last_use_at.as_deref(), &login) {
        (None, None, _) => None,
        (Some(outcome), Some(at), Some(RecordedLogin::Installed(_))) => Some(LastUse {
            outcome,
            at: parse_rfc3339(at)?,
            resets_at,
        }),
        _ => return None,
    };
    Some(Recorded {
        checked_at,
        login,
        last_use,
        source: entry.source,
    })
}

fn format_time(value: OffsetDateTime) -> Result<String, time::error::Format> {
    value.format(&Rfc3339)
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct WireDocument {
    schema_version: u8,
    updated_at: String,
    providers: Vec<WireEntry>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    declarations: Vec<DeclarationReadiness>,
    #[serde(default, deserialize_with = "present")]
    sign_ins: Option<Vec<SignInReadiness>>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct WireEntry {
    provider: String,
    state: EntryState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    credential_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    generation: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    checked_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    installed_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    installed_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    authorization_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    expires_at: Option<String>,
    #[serde(default, skip_serializing)]
    selected: EarlierSelection,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_use: Option<UseOutcome>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_use_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    resets_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    run_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ended_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    source: Option<CredentialSource>,
}

impl WireEntry {
    /// The provider's entry with its state alone, `not_delivered`; the base
    /// every entry this build writes is built on.
    fn bare(provider: AgentLoginProvider) -> Self {
        Self {
            provider: provider.as_str().to_owned(),
            state: EntryState::Login(AgentLoginState::NotDelivered),
            credential_id: None,
            generation: None,
            checked_at: None,
            installed_at: None,
            installed_path: None,
            authorization_id: None,
            expires_at: None,
            selected: EarlierSelection,
            last_use: None,
            last_use_at: None,
            resets_at: None,
            run_id: None,
            ended_at: None,
            source: None,
        }
    }

    /// The entry as the control socket reports it; `None` for a provider
    /// this build does not know.
    fn reported(self) -> Option<ProviderReadiness> {
        Some(ProviderReadiness {
            provider: AgentLoginProvider::named(&self.provider)?,
            state: match self.state {
                EntryState::Login(state) => state,
                EntryState::Other(_) => return None,
            },
            credential_id: self.credential_id,
            generation: self.generation,
            checked_at: self.checked_at,
            installed_at: self.installed_at,
            authorization_id: self.authorization_id,
            expires_at: self.expires_at,
            earlier_selection: EarlierSelection,
            last_use: self.last_use,
            last_use_at: self.last_use_at,
            resets_at: self.resets_at,
            run_id: self.run_id,
            ended_at: self.ended_at,
            source: self.source,
        })
    }
}

/// An entry's state: one this build knows, or one it does not, which only
/// an unknown provider's entry may hold. Only an OAuth provider's entry holds
/// `not_delivered` or `needs_attention`, and only an installable
/// provider's `foreign_login` or `stale_generation`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(untagged)]
enum EntryState {
    Login(AgentLoginState),
    Other(String),
}

impl EntryState {
    fn as_str(&self) -> &str {
        match self {
            Self::Login(state) => state.as_str(),
            Self::Other(state) => state,
        }
    }
}

impl KeptEntry {
    /// Where the entry stands among the kept ones: the entries of providers
    /// this build does not know as read, then the OAuth providers' in the
    /// document's order.
    fn position(&self) -> usize {
        match self {
            Self::Unknown(_) => 0,
            Self::Grant(grant) => {
                1 + brokered_providers()
                    .position(|provider| provider == grant.provider)
                    .unwrap_or(usize::MAX - 1)
            }
        }
    }
}

#[cfg(test)]
mod tests;
