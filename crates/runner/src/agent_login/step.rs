use std::borrow::Cow;
use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};

use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use tokio::sync::Notify;
use useful_execution::{
    CLAUDE_CODE_API_KEY_VARIABLE, CLAUDE_CODE_CLOUD_SELECTORS, CLAUDE_CODE_LOGIN_VARIABLE,
    CLAUDE_CODE_OAUTH_TOKEN_VARIABLE, CODEX_LOGIN_VARIABLE, CredentialWaitReason,
    EnvironmentSnapshot, FailedStepCredential, HarnessLoginOutcome, IntegrationAs,
    IntegrationProvider, StepCredentialAnswer, StepCredentialEnvironment, StepCredentialIdentity,
    StepCredentialLease, StepCredentialObservation, StepCredentialOutcome, StepCredentialRequest,
    StepCredentialRequirement, StepCredentialResolver, is_managed_runner_private_environment_name,
};

use super::blocked::AdmittedMode;
use super::cloud::{
    AssignmentSignIn, AssignmentSignInAnswer, CredentialPick, CredentialPickKind,
    CredentialPickReason, CredentialPickSource, CredentialReason, GrantTokenFailure,
    GrantTokenRefusal, GrantTokenRejection, IssuedTokenSide, Issuer, MAXIMUM_CREDENTIAL_PICKS,
    SecretFailure, SecretRefusal, TokenFailureOutcome,
};
use super::directory::LoginDirectory;
use super::grant_token::{
    AssignmentGrantTokens, StepTokenMaterial, StepTokens, hold_ended, key_service,
};
use super::hold::LoginHold;
use super::readiness::{HostDeclarationReadiness, UseOutcome};
use super::{ServiceEnvironment, claude_code, codex, login_file_present, recorded_readiness};
use crate::control_protocol::AgentLoginProvider;

const MAXIMUM_PICK_CHANGES: usize = 16;

#[derive(Clone, Debug, Eq, PartialEq)]
struct StepCredentialPick {
    source: CredentialPickSource,
    side: Option<IssuedTokenSide>,
    replaced_integration: Option<IntegrationProvider>,
}

impl StepCredentialPick {
    const HOST: Self = Self {
        source: CredentialPickSource::Host,
        side: None,
        replaced_integration: None,
    };

    fn same_choice(&self, other: &Self) -> bool {
        // Grant and authorization IDs identify the claim, but it is the
        // source and side that identify a choice for these providers.
        self.side == other.side
            && self.replaced_integration == other.replaced_integration
            && (self.source == other.source
                || matches!(
                    (&self.source, &other.source),
                    (
                        CredentialPickSource::Credential { .. },
                        CredentialPickSource::Credential { .. }
                    ) | (
                        CredentialPickSource::OrgIntegration { .. },
                        CredentialPickSource::OrgIntegration { .. }
                    )
                ))
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct StepCredentialChange {
    step: String,
    from: Option<StepCredentialPick>,
    to: Option<StepCredentialPick>,
    reason: CredentialPickReason,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct StepCredentialHistory {
    requirement: IntegrationAs,
    last: Option<StepCredentialPick>,
    changes: Vec<StepCredentialChange>,
}

type HistorySlot = Arc<Mutex<Option<StepCredentialHistory>>>;
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum CredentialKey {
    Integration(IntegrationProvider),
    Secret(String),
}

impl CredentialKey {
    fn label(&self) -> (CredentialPickKind, &str) {
        match self {
            Self::Integration(provider) => (CredentialPickKind::Integration, provider.as_str()),
            Self::Secret(key) => (CredentialPickKind::Secret, key),
        }
    }
}

type StepCredentialHistories = BTreeMap<(String, CredentialKey), HistorySlot>;

#[derive(Default)]
pub(super) struct CredentialPickRecord {
    histories: Mutex<StepCredentialHistories>,
    pub(super) changed: Notify,
}

impl CredentialPickRecord {
    fn histories(&self) -> MutexGuard<'_, StepCredentialHistories> {
        self.histories
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn history(&self, workflow: &str, key: CredentialKey) -> HistorySlot {
        let mut histories = self.histories();
        Arc::clone(histories.entry((workflow.to_owned(), key)).or_default())
    }

    pub(super) fn snapshot(&self) -> Vec<CredentialPick> {
        // Copy the slots before reading any one history.
        let slots = self.histories().clone();
        let histories: Vec<_> = slots
            .into_iter()
            .filter_map(|(key, slot)| {
                let history = slot
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .clone()?;
                Some((key, history))
            })
            .take(MAXIMUM_CREDENTIAL_PICKS)
            .collect();
        // First picks precede changes, even if the report reaches its cap.
        (0..=MAXIMUM_PICK_CHANGES)
            .flat_map(|ordinal| {
                histories.iter().filter_map(move |((path, key), history)| {
                    let (step, picked, reason) = if ordinal == 0 {
                        let first = history
                            .changes
                            .first()
                            .map_or(&history.last, |change| &change.from);
                        (None, first, None)
                    } else {
                        let change = history.changes.get(ordinal - 1)?;
                        (Some(change.step.clone()), &change.to, Some(change.reason))
                    };
                    let (kind, integration) = key.label();
                    Some(CredentialPick {
                        workflow_path: Some(path.clone()),
                        kind,
                        integration: integration.to_owned(),
                        replaced_integration: picked
                            .as_ref()
                            .and_then(|pick| pick.replaced_integration)
                            .map(|provider| provider.as_str().to_owned()),
                        requirement: Some(history.requirement),
                        ordinal,
                        step,
                        source: picked
                            .as_ref()
                            .map_or(CredentialPickSource::None, |pick| pick.source.clone()),
                        reason,
                    })
                })
            })
            .take(MAXIMUM_CREDENTIAL_PICKS)
            .collect()
    }
}

struct NativeLogin {
    binding: (OsString, OsString),
    installed: Option<(String, u64)>,
    unmet: Option<StepCredentialOutcome>,
}

struct NativeLease {
    credential: StepCredentialLease,
    path: PathBuf,
}

impl NativeLogin {
    fn pick(&self) -> StepCredentialPick {
        StepCredentialPick {
            source: CredentialPickSource::Credential {
                credential_id: self.installed.as_ref().map(|(id, _)| id.clone()),
            },
            side: Some(IssuedTokenSide::Member),
            replaced_integration: None,
        }
    }

    fn identity(&self) -> Option<StepCredentialIdentity> {
        self.installed
            .as_ref()
            .map(|(id, generation)| StepCredentialIdentity::NativeLogin {
                id: id.clone(),
                generation: *generation,
            })
    }
}

pub(crate) struct StepResolver {
    process: EnvironmentSnapshot,
    directory: Option<LoginDirectory>,
    mode: AdmittedMode,
    tokens: Weak<StepTokens>,
    declarations: Vec<HostDeclarationReadiness>,
    // Zero for embedded runs, odd while a tree has commands in flight.
    command_epoch: AtomicU64,
}

impl StepResolver {
    pub(super) fn new(
        process: &EnvironmentSnapshot,
        directory: Option<&LoginDirectory>,
        mode: &AdmittedMode,
        tokens: &AssignmentGrantTokens,
        declarations: Vec<HostDeclarationReadiness>,
    ) -> Option<Arc<Self>> {
        Some(Arc::new(Self {
            process: process.clone(),
            directory: directory.cloned(),
            mode: mode.clone(),
            tokens: tokens.step_tokens()?,
            declarations,
            command_epoch: AtomicU64::new(0),
        }))
    }

    pub(crate) fn track_commands(&self) {
        self.command_epoch.store(2, Ordering::Release);
    }

    pub(crate) fn start_commands(&self) {
        self.command_epoch.fetch_add(1, Ordering::AcqRel);
    }

    pub(crate) fn end_commands(&self) {
        let epoch = self.command_epoch.fetch_add(1, Ordering::AcqRel);
        let Some(tokens) = self.tokens.upgrade() else {
            return;
        };
        let clear = move || {
            if let Some(setup) = tokens.setup.upgrade() {
                setup.holds.clear(&tokens.assignment_id, Some(epoch));
            }
        };
        // Reading native logins can hold the registry lock on a blocking worker.
        match tokio::runtime::Handle::try_current() {
            Ok(runtime) => drop(runtime.spawn_blocking(clear)),
            Err(_) => clear(),
        }
    }

    fn active_command_epoch(&self) -> io::Result<u64> {
        let epoch = self.command_epoch.load(Ordering::Acquire);
        if epoch != 0 && epoch.is_multiple_of(2) {
            return Err(hold_ended());
        }
        Ok(epoch)
    }

    fn wants_sign_in(
        &self,
        requirement: &StepCredentialRequirement,
    ) -> Option<(AgentLoginProvider, &'static str)> {
        if self.mode == AdmittedMode::Host {
            return None;
        }
        let (provider, variable) = match requirement.provider {
            IntegrationProvider::ClaudeCode => {
                (AgentLoginProvider::ClaudeCode, CLAUDE_CODE_LOGIN_VARIABLE)
            }
            IntegrationProvider::Codex => (AgentLoginProvider::Codex, CODEX_LOGIN_VARIABLE),
            _ => return None,
        };
        wants_native(requirement, variable).then_some((provider, variable))
    }

    fn lease_sign_in(
        &self,
        tokens: &StepTokens,
        (provider, variable): (AgentLoginProvider, &'static str),
        sign_in: AssignmentSignIn,
        epoch: u64,
        retrying: bool,
    ) -> io::Result<Option<(NativeLogin, Option<NativeLease>)>> {
        let setup = tokens.setup.upgrade().ok_or_else(hold_ended)?;
        let lease = StepCredentialLease {
            id: useful_support::generate_idempotency_key().map_err(io::Error::other)?,
            variable: variable.to_owned(),
        };
        let AssignmentSignIn {
            sign_in_id,
            generation,
            ..
        } = sign_in;
        let hold = LoginHold {
            assignment_id: tokens.assignment_id.clone(),
            command_epoch: epoch,
            provider,
            agent_login_id: sign_in_id.clone(),
            generation,
        };
        Ok(setup
            .hold_sign_in(&lease.id, hold, retrying)
            .map(|selection| {
                let lease = selection.unmet.is_none().then(|| NativeLease {
                    credential: lease,
                    path: selection.path.clone(),
                });
                let login = NativeLogin {
                    binding: (variable.into(), selection.path.into_os_string()),
                    installed: Some((sign_in_id, selection.generation)),
                    unmet: selection.unmet,
                };
                (login, lease)
            }))
    }

    fn fallback(
        &self,
        requirement: &StepCredentialRequirement,
        declarations: &[HostDeclarationReadiness],
        environment: &mut StepCredentialEnvironment,
    ) -> Option<StepCredentialPick> {
        if self.mode != AdmittedMode::Unnamed {
            return None;
        }
        let host = StepCredentialPick::HOST;
        let mut used_host = false;
        let names = if requirement.provider == IntegrationProvider::ClaudeCode {
            let config = OsStr::new(CLAUDE_CODE_LOGIN_VARIABLE);
            if offers_name(requirement, config)
                && let Some(value) = self
                    .process
                    .variable(config)
                    .filter(|value| !value.is_empty())
            {
                environment.insert(config.to_owned(), value.to_owned());
                used_host = true;
            }
            let mut host_has_key_or_token = false;
            for name in [
                CLAUDE_CODE_API_KEY_VARIABLE,
                CLAUDE_CODE_OAUTH_TOKEN_VARIABLE,
            ] {
                let name = OsStr::new(name);
                if let Some(value) = self
                    .process
                    .variable(name)
                    .filter(|value| !value.is_empty())
                {
                    if offers_name(requirement, name) {
                        environment.insert(name.to_owned(), value.to_owned());
                        return Some(host);
                    }
                    host_has_key_or_token = true;
                }
            }
            if host_has_key_or_token {
                return used_host.then_some(host);
            }
            CLAUDE_CODE_CLOUD_SELECTORS
        } else {
            requirement.provider.environment_names()
        };
        // A request may narrow the provider's host names to the ones that reach the step.
        for &name in names {
            if requirement.declared
                && declarations
                    .iter()
                    .any(|declaration| declaration.cloud_provider.selectors().contains(&name))
            {
                continue;
            }
            let name = OsStr::new(name);
            if offers_name(requirement, name)
                && let Some(value) = self.process.variable(name)
                && (requirement.provider != IntegrationProvider::ClaudeCode || !value.is_empty())
            {
                environment.insert(name.to_owned(), value.to_owned());
                used_host = true;
            }
        }
        used_host.then_some(host)
    }

    fn declarations_for(
        &self,
        requirement: &StepCredentialRequirement,
    ) -> Cow<'_, [HostDeclarationReadiness]> {
        if requirement.provider == IntegrationProvider::ClaudeCode
            && requirement.declared
            && let Some(document) = self.directory.as_ref().and_then(recorded_readiness)
        {
            return Cow::Owned(document.declarations);
        }
        Cow::Borrowed(&self.declarations)
    }

    fn declared_host<'a>(
        &self,
        requirement: &StepCredentialRequirement,
        declarations: &'a [HostDeclarationReadiness],
        environment: &mut StepCredentialEnvironment,
    ) -> Option<&'a HostDeclarationReadiness> {
        if requirement.provider != IntegrationProvider::ClaudeCode
            || !requirement.declared
            || requirement.side == IntegrationAs::Member
            || self.mode == AdmittedMode::Host
        {
            return None;
        }
        let declaration = declarations.iter().find(|declaration| {
            declaration
                .cloud_provider
                .selectors()
                .iter()
                .any(|selector| {
                    self.process
                        .variable(OsStr::new(selector))
                        .is_some_and(|value| !value.is_empty())
                })
        })?;
        let provider = declaration.cloud_provider;
        environment.extend(
            self.process
                .variables()
                .iter()
                .filter(|(name, _)| {
                    name.to_str().is_some_and(|name| {
                        provider.selectors().contains(&name) || provider.configures(name)
                    })
                })
                .map(|(name, value)| (name.clone(), value.clone())),
        );
        Some(declaration)
    }

    fn resolve_provider(
        &self,
        tokens: &StepTokens,
        requirement: &StepCredentialRequirement,
        native_login: Option<&NativeLogin>,
        declarations: &[HostDeclarationReadiness],
        // The step that waits for a Cloud outage to end; a probe names none and never waits.
        waiting_step: Option<(&str, &str)>,
        answer: &mut StepCredentialAnswer,
    ) -> io::Result<(
        Option<StepCredentialPick>,
        Option<GrantTokenFailure>,
        Option<StepCredentialIdentity>,
    )> {
        let (provider, side) = (requirement.provider, requirement.side);
        let environment = &mut answer.environment;
        if let Some(native) = native_login {
            let (variable, value) = &native.binding;
            environment.insert(variable.clone(), value.clone());
            return Ok((Some(native.pick()), None, native.identity()));
        }
        let Some(token_provider) = step_token_provider(requirement) else {
            return Ok((
                self.fallback(requirement, declarations, environment),
                None,
                None,
            ));
        };
        let resolved = tokens.resolve(
            token_provider,
            side,
            requirement.declared && waiting_step.is_some(),
            waiting_step.unwrap_or_default(),
        )?;
        let mut identity = None;
        let pick = match resolved.token {
            Some((held, material)) => {
                let source = match &held.issuer {
                    Issuer::Grant(id) => CredentialPickSource::Credential {
                        credential_id: Some(id.clone()),
                    },
                    Issuer::Installation(id) => CredentialPickSource::OrgIntegration {
                        installation_id: id.clone(),
                    },
                    Issuer::IntegrationToken(id) => {
                        if key_service(provider).is_some() {
                            identity = Some(StepCredentialIdentity::Key {
                                id: id.clone(),
                                version: held.generation,
                            });
                        }
                        CredentialPickSource::Token {
                            credential_id: id.clone(),
                        }
                    }
                };
                match material {
                    StepTokenMaterial::CodexHome(home) => {
                        environment.insert(CODEX_LOGIN_VARIABLE.into(), home.into_os_string());
                    }
                    StepTokenMaterial::Token(token) => environment.extend(
                        held.environment(&token).into_iter().filter(|(name, _)| {
                            (offers_name(requirement, name)
                                || resolved
                                    .provider_names
                                    .iter()
                                    .any(|offered| OsStr::new(offered) == name))
                                && (provider != IntegrationProvider::ClaudeCode
                                    || name == OsStr::new(CLAUDE_CODE_API_KEY_VARIABLE))
                        }),
                    ),
                }
                Some(StepCredentialPick {
                    source,
                    side: Some(held.side),
                    replaced_integration: None,
                })
            }
            None => match self.declared_host(requirement, declarations, environment) {
                Some(declaration) => {
                    identity = Some(StepCredentialIdentity::HostDeclaration {
                        id: declaration.id.clone(),
                    });
                    Some(StepCredentialPick {
                        source: CredentialPickSource::DeclaredHost {
                            credential_id: declaration.id.clone(),
                        },
                        side: Some(IssuedTokenSide::Org),
                        replaced_integration: None,
                    })
                }
                None => self.fallback(requirement, declarations, environment),
            },
        };
        if !resolved.provider_names.is_empty() {
            answer
                .provider_names
                .insert(provider, resolved.provider_names);
        }
        Ok((pick, resolved.failure, identity))
    }

    fn waits_if_unfulfilled(&self, requirement: &StepCredentialRequirement) -> bool {
        // In Cloud mode a forwarded coding-agent login can wait for a Cloud sign-in.
        requirement.declared
            || (matches!(self.mode, AdmittedMode::Cloud(_))
                && match requirement.provider {
                    IntegrationProvider::Codex => wants_native(requirement, CODEX_LOGIN_VARIABLE),
                    IntegrationProvider::ClaudeCode => {
                        wants_native(requirement, CLAUDE_CODE_LOGIN_VARIABLE)
                    }
                    _ => true,
                })
    }

    fn host_login_file_present(&self, requirement: &StepCredentialRequirement) -> bool {
        if self.mode != AdmittedMode::Unnamed || requirement.declared {
            return false;
        }
        let (home, file) = match requirement.provider {
            IntegrationProvider::Codex => (codex::DEFAULT_HOME, codex::AUTH_FILE),
            IntegrationProvider::ClaudeCode => {
                (claude_code::DEFAULT_HOME, claude_code::CREDENTIALS_FILE)
            }
            _ => return false,
        };
        ServiceEnvironment::of(&self.process)
            .under_home(home)
            .is_some_and(|home| login_file_present(&home.join(file)))
    }

    fn probe_candidate(
        &self,
        requirement: &StepCredentialRequirement,
        failed: Option<&FailedStepCredential>,
    ) -> io::Result<bool> {
        let tokens = self.tokens.upgrade().ok_or_else(hold_ended)?;
        tokens.ensure_active()?;
        let epoch = self.active_command_epoch()?;
        let leased = if let Some(agent) = self.wants_sign_in(requirement) {
            match tokens.ask_sign_in(agent.0)? {
                Ok(AssignmentSignInAnswer::SignedIn(sign_in)) => {
                    self.lease_sign_in(&tokens, agent, sign_in, epoch, false)?
                }
                Ok(_) => None,
                Err(_) if waits_for_sign_in(requirement) => return Ok(false),
                Err(_) => None,
            }
        } else {
            None
        };
        let native_login = if let Some((login, lease)) = leased {
            if let Some(lease) = lease {
                self.release(lease.credential, None)?;
            }
            Some(login)
        } else {
            None
        };
        let native_login = native_login.as_ref().filter(|login| login.unmet.is_none());
        let declarations = self.declarations_for(requirement);
        let (pick, _, identity) = self.resolve_provider(
            &tokens,
            requirement,
            native_login,
            &declarations,
            None,
            &mut StepCredentialAnswer::default(),
        )?;
        tokens.ensure_active()?;
        Ok(match failed {
            None => pick.is_some() || self.host_login_file_present(requirement),
            Some(failed) => identity
                .is_some_and(|identity| credential_is_repaired(&identity, failed, &declarations)),
        })
    }
}

fn credential_is_repaired(
    current: &StepCredentialIdentity,
    failed: &FailedStepCredential,
    declarations: &[HostDeclarationReadiness],
) -> bool {
    use StepCredentialIdentity::{HostDeclaration, Key, NativeLogin, Unidentified};

    match (current, &failed.identity) {
        (Unidentified, _) => false,
        (_, Unidentified) => true,
        (
            NativeLogin { id, generation },
            NativeLogin {
                id: prior,
                generation: previous,
            },
        )
        | (
            Key {
                id,
                version: generation,
            },
            Key {
                id: prior,
                version: previous,
            },
        ) => id != prior || generation > previous,
        (HostDeclaration { id }, HostDeclaration { id: prior }) if id == prior => {
            let Ok(failed_at) = OffsetDateTime::parse(&failed.failed_at, &Rfc3339) else {
                return false;
            };
            declarations
                .iter()
                .find(|declaration| declaration.id == *id)
                .and_then(|declaration| declaration.last_use)
                .is_some_and(|check| check.outcome == UseOutcome::Accepted && check.at > failed_at)
        }
        _ => true,
    }
}

fn offers_name(requirement: &StepCredentialRequirement, name: &OsStr) -> bool {
    requirement
        .names
        .iter()
        .any(|offered| OsStr::new(offered) == name)
}

fn wants_native(requirement: &StepCredentialRequirement, variable: &str) -> bool {
    requirement.side != IntegrationAs::Org && offers_name(requirement, OsStr::new(variable))
}

fn waits_for_sign_in(requirement: &StepCredentialRequirement) -> bool {
    requirement.declared || requirement.provider == IntegrationProvider::ClaudeCode
}

fn step_token_provider(requirement: &StepCredentialRequirement) -> Option<IntegrationProvider> {
    let provider = requirement.provider;
    let name = match provider {
        IntegrationProvider::ClaudeCode => CLAUDE_CODE_API_KEY_VARIABLE,
        IntegrationProvider::Codex => CODEX_LOGIN_VARIABLE,
        _ => return Some(provider),
    };
    (requirement.declared && offers_name(requirement, OsStr::new(name))).then_some(provider)
}

fn secret_pick_failure(failure: SecretFailure) -> Option<GrantTokenFailure> {
    let SecretFailure::Refused { reason, .. } = failure else {
        return None;
    };
    let refusal = match reason {
        SecretRefusal::Unauthorized => GrantTokenRefusal::Unauthorized,
        SecretRefusal::NoMember => GrantTokenRefusal::NoMember,
        SecretRefusal::Revoked => GrantTokenRefusal::Revoked,
        SecretRefusal::NeedsAttention => GrantTokenRefusal::NeedsAttention,
        SecretRefusal::AssignmentNotCurrent => GrantTokenRefusal::AssignmentNotCurrent,
        // `unavailable` says Cloud cannot open its store, not that it refused the secret.
        SecretRefusal::Unavailable => return None,
    };
    Some(GrantTokenFailure::Refused(refusal))
}

fn unmet_secret(failure: SecretFailure) -> Option<StepCredentialOutcome> {
    let SecretFailure::Refused { reason, no_member } = failure else {
        return None;
    };
    let reason = match reason {
        SecretRefusal::Unauthorized | SecretRefusal::Revoked => CredentialWaitReason::Missing,
        SecretRefusal::NeedsAttention => CredentialWaitReason::Expired,
        SecretRefusal::NoMember
        | SecretRefusal::AssignmentNotCurrent
        | SecretRefusal::Unavailable => {
            return None;
        }
    };
    Some(StepCredentialOutcome::Unmet {
        reason,
        resets_at: None,
        no_member,
    })
}

/// The outcome of a requirement nothing met, using what Cloud answered the token or key request.
fn unfulfilled_credential(
    requirement: &StepCredentialRequirement,
    failure: Option<GrantTokenFailure>,
    no_member: bool,
    native_unmet: Option<StepCredentialOutcome>,
) -> StepCredentialOutcome {
    let no_member = no_member || failure.is_some_and(GrantTokenFailure::no_member);
    let member_only = requirement.side == IntegrationAs::Member;
    // If Cloud selected a native login for the actor, that login's last use
    // still determines its wait when an API key request also fails.
    if let Some(StepCredentialOutcome::Unmet {
        reason, resets_at, ..
    }) = native_unmet
    {
        return StepCredentialOutcome::Unmet {
            reason,
            resets_at,
            no_member: no_member && !member_only,
        };
    }
    if no_member && member_only {
        return StepCredentialOutcome::Unavailable;
    }
    let reason = match failure.and_then(GrantTokenFailure::rejection) {
        None if failure == Some(GrantTokenFailure::NoRoute)
            || (failure.is_none() && step_token_provider(requirement).is_none()) =>
        {
            CredentialWaitReason::Missing
        }
        Some(GrantTokenRejection::Refused(
            GrantTokenRefusal::Unauthorized
            | GrantTokenRefusal::NoMember
            | GrantTokenRefusal::Revoked
            | GrantTokenRefusal::ProviderUnavailable,
        )) => CredentialWaitReason::Missing,
        Some(GrantTokenRejection::Refused(GrantTokenRefusal::NeedsAttention)) => {
            CredentialWaitReason::Refused
        }
        Some(GrantTokenRejection::NeedsAttention(reason)) => match reason {
            CredentialReason::Expired => CredentialWaitReason::Expired,
            CredentialReason::Refused => CredentialWaitReason::Refused,
            CredentialReason::Exhausted => CredentialWaitReason::Exhausted,
            CredentialReason::ScopeMissing => CredentialWaitReason::ScopeMissing,
            CredentialReason::UnverifiedAuthority => CredentialWaitReason::UnverifiedAuthority,
        },
        None | Some(GrantTokenRejection::Refused(GrantTokenRefusal::AssignmentNotCurrent)) => {
            return StepCredentialOutcome::Unanswered;
        }
    };
    StepCredentialOutcome::Unmet {
        reason,
        resets_at: None,
        no_member,
    }
}

fn pick_priority(pick: Option<&StepCredentialPick>) -> u8 {
    match pick.map(|pick| (&pick.source, pick.side)) {
        Some((CredentialPickSource::Credential { .. }, Some(IssuedTokenSide::Member))) => 5,
        Some((_, Some(IssuedTokenSide::Member))) => 4,
        Some((CredentialPickSource::DeclaredHost { .. }, Some(IssuedTokenSide::Org))) => 2,
        Some((_, Some(IssuedTokenSide::Org))) => 3,
        Some((_, None)) => 1,
        None => 0,
    }
}

fn record_pick(
    history: &mut Option<StepCredentialHistory>,
    requirement: IntegrationAs,
    step: &str,
    picked: Option<StepCredentialPick>,
    failure: Option<GrantTokenFailure>,
    skipped_native_login: Option<&NativeLogin>,
) -> bool {
    let Some(history) = history else {
        *history = Some(StepCredentialHistory {
            requirement,
            last: picked,
            changes: Vec::new(),
        });
        return true;
    };
    // A file's record is of the requirement it was first resolved under. The same file
    // reached under another requirement is answered for that one, not a change of this.
    if history.requirement != requirement || history.changes.len() == MAXIMUM_PICK_CHANGES {
        return false;
    }
    let same = match (&history.last, &picked) {
        (Some(last), Some(pick)) => last.same_choice(pick),
        (None, None) => true,
        _ => false,
    };
    if same {
        return false;
    }
    let reason = if pick_priority(picked.as_ref()) > pick_priority(history.last.as_ref()) {
        CredentialPickReason::PreferredCredentialAvailable
    } else if skipped_native_login.is_some_and(|login| {
        history
            .last
            .as_ref()
            .is_some_and(|previous| previous.same_choice(&login.pick()))
    }) {
        CredentialPickReason::Refused(GrantTokenRefusal::NeedsAttention)
    } else if let Some(refusal) = failure.and_then(GrantTokenFailure::refusal) {
        CredentialPickReason::Refused(refusal)
    } else {
        CredentialPickReason::CloudUnavailable
    };
    history.changes.push(StepCredentialChange {
        step: step.to_owned(),
        from: std::mem::replace(&mut history.last, picked.clone()),
        to: picked,
        reason,
    });
    true
}

impl StepCredentialResolver for StepResolver {
    fn resolve(&self, request: StepCredentialRequest) -> io::Result<StepCredentialAnswer> {
        let tokens = self
            .tokens
            .upgrade()
            .ok_or_else(super::grant_token::hold_ended)?;
        tokens.ensure_active()?;
        let epoch = self.active_command_epoch()?;
        let mut answer = StepCredentialAnswer::default();
        // The provider whose pick put each of its names in the step's environment.
        let mut supplied_by = BTreeMap::new();
        let resolved = (|| {
            for &provider in &request.withheld {
                if let Some(names) = tokens.listed_provider_names(provider) {
                    answer.provider_names.insert(provider, names);
                }
            }
            for requirement in &request.requirements {
                let provider = requirement.provider;
                let own_agent = request.agent == Some(provider);
                let mut no_member = false;
                let step = (request.workflow_path.as_str(), request.step.as_str());
                let retrying = request.retrying_credential_wait;
                let leased = if let Some(agent) = self.wants_sign_in(requirement) {
                    match tokens.resolve_sign_in(agent.0, step, waits_for_sign_in(requirement))? {
                        AssignmentSignInAnswer::SignedIn(sign_in) => {
                            self.lease_sign_in(&tokens, agent, sign_in, epoch, retrying)?
                        }
                        refusal => {
                            no_member = matches!(refusal, AssignmentSignInAnswer::NoMember);
                            None
                        }
                    }
                } else {
                    None
                };
                let leased = leased.map(|(login, lease)| {
                    if let Some(lease) = lease {
                        answer.leases.push(lease.credential);
                        answer.private_directories.push(lease.path);
                    }
                    login
                });
                let native_login = leased.as_ref();
                // A refused or exhausted login gives way to the next credential the side
                // allows, unless a retry asks for it.
                let native_unmet = native_login.and_then(|login| login.unmet);
                let (picked, failure, identity) = self.resolve_provider(
                    &tokens,
                    requirement,
                    native_login.filter(|_| native_unmet.is_none()),
                    &self.declarations_for(requirement),
                    Some((&request.workflow_path, &request.step)),
                    &mut answer,
                )?;
                let picked = picked.or_else(|| {
                    (own_agent && self.host_login_file_present(requirement))
                        .then_some(StepCredentialPick::HOST)
                });
                // Taken after the resolution, which may wait for Cloud.
                let history = tokens
                    .picks
                    .history(&request.workflow_path, CredentialKey::Integration(provider));
                let mut history = history.lock().unwrap_or_else(PoisonError::into_inner);
                if picked.is_some() {
                    let named = provider.step_credential_names().iter().copied();
                    let listed = answer
                        .provider_names
                        .get(&provider)
                        .into_iter()
                        .flatten()
                        .map(String::as_str);
                    for name in named.chain(listed) {
                        if answer.environment.contains_key(OsStr::new(name)) {
                            supplied_by.insert(name.to_owned(), provider);
                        }
                    }
                }
                if let Some(identity) = identity {
                    answer.identities.insert(provider, identity);
                } else if picked
                    .as_ref()
                    .is_none_or(|pick| pick.source == CredentialPickSource::Host)
                {
                    answer
                        .identities
                        .insert(provider, StepCredentialIdentity::Unidentified);
                }
                if picked.is_some() {
                    answer.outcomes.insert(provider, StepCredentialOutcome::Met);
                } else if own_agent || self.waits_if_unfulfilled(requirement) {
                    answer.outcomes.insert(
                        provider,
                        unfulfilled_credential(requirement, failure, no_member, native_unmet),
                    );
                }
                if record_pick(
                    &mut history,
                    requirement.side,
                    &request.step,
                    picked,
                    failure,
                    native_unmet.and(native_login),
                ) {
                    tokens.picks.changed.notify_one();
                }
            }
            // A required secret Cloud issues takes its key and file partner from any provider.
            for (key, side) in &request.secrets {
                let history = tokens
                    .picks
                    .history(&request.workflow_path, CredentialKey::Secret(key.clone()));
                let mut history = history.lock().unwrap_or_else(PoisonError::into_inner);
                let secret = tokens.resolve_secret(key, *side)?;
                let file_key = format!("{key}_FILE");
                let picked = if let Some((held, value)) = secret.secret {
                    let provider = supplied_by.remove(key.as_str());
                    let file_provider = supplied_by.remove(file_key.as_str());
                    answer.environment.extend(held.environment(key, &value));
                    // The step no longer uses what the secret replaced, so its harness
                    // result says nothing about that provider's credential.
                    for replaced in provider.iter().chain(&file_provider) {
                        answer.identities.remove(replaced);
                    }
                    let (replaced_leases, kept) = std::mem::take(&mut answer.leases)
                        .into_iter()
                        .partition(|lease| lease.variable == *key || lease.variable == file_key);
                    answer.leases = kept;
                    for lease in replaced_leases {
                        let _ = self.release(lease, None);
                    }
                    Some(StepCredentialPick {
                        source: CredentialPickSource::Secret {
                            credential_id: held.secret_id,
                        },
                        side: Some(held.side),
                        replaced_integration: provider.or(file_provider),
                    })
                } else {
                    if let Some(failure) = secret.failure {
                        tokens.record_secret_failure(failure);
                    }
                    let mut used_host = false;
                    if self.mode == AdmittedMode::Unnamed {
                        for name in [key, &file_key].map(OsStr::new) {
                            if !is_managed_runner_private_environment_name(name)
                                && let Some(value) = self.process.variable(name)
                                && let std::collections::btree_map::Entry::Vacant(entry) =
                                    answer.environment.entry(name.to_owned())
                            {
                                entry.insert(value.to_owned());
                                used_host = true;
                            }
                        }
                    }
                    used_host.then_some(StepCredentialPick::HOST)
                };
                // The step reads the key or its file partner, so either one fills it.
                let filled = [key, &file_key]
                    .iter()
                    .any(|name| answer.environment.contains_key(OsStr::new(name)));
                let outcome = if filled {
                    Some(StepCredentialOutcome::Met)
                } else {
                    secret.failure.and_then(unmet_secret)
                };
                if let Some(outcome) = outcome {
                    answer.secret_outcomes.insert(key.clone(), outcome);
                }
                if record_pick(
                    &mut history,
                    *side,
                    &request.step,
                    picked,
                    secret.failure.and_then(secret_pick_failure),
                    None,
                ) {
                    tokens.picks.changed.notify_one();
                }
            }
            answer.private_directories.retain(|path| {
                answer.leases.iter().any(|lease| {
                    answer
                        .environment
                        .get(OsStr::new(&lease.variable))
                        .is_some_and(|value| value == path.as_os_str())
                })
            });
            tokens.ensure_active()?;
            if self.active_command_epoch()? != epoch {
                return Err(hold_ended());
            }
            Ok(())
        })();
        if let Err(error) = resolved {
            for lease in answer.leases {
                let _ = self.release(lease, None);
            }
            return Err(error);
        }
        Ok(answer)
    }

    fn release(
        &self,
        lease: StepCredentialLease,
        outcome: Option<HarnessLoginOutcome>,
    ) -> io::Result<()> {
        if let Some(tokens) = self.tokens.upgrade()
            && let Some(setup) = tokens.setup.upgrade()
        {
            setup.release_login(&tokens.assignment_id, &lease.id, outcome);
        }
        Ok(())
    }

    fn probe(&self, requirement: &StepCredentialRequirement) -> io::Result<bool> {
        self.probe_candidate(requirement, None)
    }

    fn probe_secret(&self, key: &str, side: IntegrationAs) -> io::Result<bool> {
        let tokens = self.tokens.upgrade().ok_or_else(hold_ended)?;
        self.active_command_epoch()?;
        Ok(tokens.resolve_secret(key, side)?.secret.is_some())
    }

    fn run_has_no_member(&self) -> io::Result<bool> {
        if self.mode == AdmittedMode::Host {
            return Ok(false);
        }
        let tokens = self.tokens.upgrade().ok_or_else(hold_ended)?;
        Ok(!tokens.assignment_has_member()?)
    }

    fn probe_repair(
        &self,
        requirement: &StepCredentialRequirement,
        failed: &FailedStepCredential,
    ) -> io::Result<bool> {
        self.probe_candidate(requirement, Some(failed))
    }

    fn observe(&self, observation: StepCredentialObservation) -> bool {
        let Some(service) = key_service(observation.provider) else {
            return false;
        };
        let Some(tokens) = self.tokens.upgrade() else {
            return false;
        };
        let Some(StepCredentialIdentity::Key { id, version }) = observation.identity else {
            return false;
        };
        let outcome = match observation.outcome {
            HarnessLoginOutcome::Accepted => return true,
            HarnessLoginOutcome::Refused => TokenFailureOutcome::Refused,
            HarnessLoginOutcome::Exhausted { resets_at } => {
                TokenFailureOutcome::Exhausted { resets_at }
            }
        };
        tokens.report_key_failure(service, id, version, outcome);
        true
    }
}

impl std::fmt::Debug for StepResolver {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("StepResolver")
    }
}

impl PartialEq for StepResolver {
    fn eq(&self, other: &Self) -> bool {
        self.tokens.ptr_eq(&other.tokens)
    }
}

impl Eq for StepResolver {}

#[cfg(test)]
mod tests;
