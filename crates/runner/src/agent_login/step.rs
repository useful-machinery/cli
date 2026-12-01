use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::io;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};

use tokio::sync::Notify;
use useful_execution::{
    CLAUDE_CODE_API_KEY_VARIABLE, CLAUDE_CODE_CLOUD_SELECTORS, CLAUDE_CODE_LOGIN_VARIABLE,
    CODEX_LOGIN_VARIABLE, EnvironmentSnapshot, IntegrationAs, IntegrationProvider,
    StepCredentialEnvironment, StepCredentialObservation, StepCredentialOutcome,
    StepCredentialRequest, StepCredentialRequirement, StepCredentialResolver,
};

use super::blocked::AdmittedMode;
use super::cloud::{
    CredentialPick, CredentialPickReason, CredentialPickSource, GrantTokenFailure, IssuedTokenSide,
    Issuer, MAXIMUM_CREDENTIAL_PICKS, TokenFailureOutcome,
};
use super::directory::LoginDirectory;
use super::grant_token::{AssignmentGrantTokens, StepTokenMaterial, StepTokens, key_service};
use super::readiness::HostDeclarationReadiness;
use super::{AddedLogin, ServiceEnvironment, agent_logins, offered_login, recorded_readiness};
use crate::control_protocol::AgentLoginProvider;

const MAXIMUM_PICK_CHANGES: usize = 16;

#[derive(Clone, Debug, Eq, PartialEq)]
struct StepCredentialPick {
    source: CredentialPickSource,
    side: Option<IssuedTokenSide>,
}

impl StepCredentialPick {
    fn same_choice(&self, other: &Self) -> bool {
        // Grant and authorization IDs identify the claim, but it is the
        // source and side that identify a choice for these providers.
        self.side == other.side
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
type StepCredentialHistories = BTreeMap<(String, IntegrationProvider), HistorySlot>;
type StepKeys = BTreeMap<(String, String), BTreeMap<IntegrationProvider, StepKey>>;

#[derive(Clone)]
struct StepKey {
    token_id: String,
    version: u64,
}

#[derive(Default)]
pub(super) struct CredentialPickRecord {
    histories: Mutex<StepCredentialHistories>,
    // Observations identify the key a specific step received, even if its slot has refreshed.
    keys: Mutex<StepKeys>,
    pub(super) changed: Notify,
}

impl CredentialPickRecord {
    fn histories(&self) -> MutexGuard<'_, StepCredentialHistories> {
        self.histories
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn history(&self, workflow: &str, provider: IntegrationProvider) -> HistorySlot {
        let mut histories = self.histories();
        Arc::clone(
            histories
                .entry((workflow.to_owned(), provider))
                .or_default(),
        )
    }

    fn keys(&self) -> MutexGuard<'_, StepKeys> {
        self.keys.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(super) fn snapshot(&self) -> Vec<CredentialPick> {
        // Copy the slots before waiting for a resolution on any one key.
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
                histories
                    .iter()
                    .filter_map(move |((path, integration), history)| {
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
                        Some(CredentialPick {
                            workflow_path: Some(path.clone()),
                            integration: integration.as_str().to_owned(),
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

pub(crate) struct StepResolver {
    process: EnvironmentSnapshot,
    directory: Option<LoginDirectory>,
    mode: AdmittedMode,
    tokens: Weak<StepTokens>,
    declarations: Vec<HostDeclarationReadiness>,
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
        }))
    }

    fn native_logins(&self) -> Vec<(AddedLogin, Option<String>)> {
        let service = ServiceEnvironment::of(&self.process);
        self.directory.as_ref().map_or_else(Vec::new, |directory| {
            let document = recorded_readiness(directory);
            agent_logins(service.under(self.mode.credential_mode()), directory)
                .into_iter()
                .map(|login| {
                    let id = offered_login(&login, document.as_ref())
                        .map(|offered| offered.agent_login_id);
                    (login, id)
                })
                .collect()
        })
    }

    fn fallback(
        &self,
        requirement: &StepCredentialRequirement,
        environment: &mut StepCredentialEnvironment,
    ) -> Option<StepCredentialPick> {
        if self.mode != AdmittedMode::Unnamed {
            return None;
        }
        let host = StepCredentialPick {
            source: CredentialPickSource::Host,
            side: None,
        };
        let names = if requirement.provider == IntegrationProvider::ClaudeCode {
            let mut host_has_key_or_token = false;
            for name in [CLAUDE_CODE_API_KEY_VARIABLE, CLAUDE_CODE_LOGIN_VARIABLE] {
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
                return None;
            }
            CLAUDE_CODE_CLOUD_SELECTORS
        } else {
            requirement.provider.environment_names()
        };
        let mut used_host = false;
        // A request may narrow the provider's host names to the ones that reach the step.
        for &name in names {
            if requirement.declared
                && self
                    .declarations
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

    fn declared_host(
        &self,
        requirement: &StepCredentialRequirement,
        environment: &mut StepCredentialEnvironment,
    ) -> Option<StepCredentialPick> {
        if requirement.provider != IntegrationProvider::ClaudeCode
            || !requirement.declared
            || requirement.side == IntegrationAs::Member
            || self.mode == AdmittedMode::Host
        {
            return None;
        }
        let declaration = self.declarations.iter().find(|declaration| {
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
        Some(StepCredentialPick {
            source: CredentialPickSource::DeclaredHost {
                credential_id: declaration.id.clone(),
            },
            side: Some(IssuedTokenSide::Org),
        })
    }

    fn resolve_provider(
        &self,
        tokens: &StepTokens,
        requirement: &StepCredentialRequirement,
        logins: &[(AddedLogin, Option<String>)],
        environment: &mut StepCredentialEnvironment,
    ) -> io::Result<(
        Option<StepCredentialPick>,
        Option<GrantTokenFailure>,
        Option<StepKey>,
    )> {
        let StepCredentialRequirement { provider, side, .. } = *requirement;
        let token_provider = if let Some((agent, variable)) = native_agent(provider) {
            if wants_native(requirement, variable)
                && let Some((login, id)) = logins.iter().find(|(login, _)| login.provider == agent)
            {
                environment.insert(login.added.0.clone(), login.added.1.clone());
                return Ok((
                    Some(StepCredentialPick {
                        source: CredentialPickSource::Credential {
                            credential_id: id.clone(),
                        },
                        side: Some(IssuedTokenSide::Member),
                    }),
                    None,
                    None,
                ));
            }
            let Some(service) = key_service(provider).filter(|_| {
                let name = if provider == IntegrationProvider::ClaudeCode {
                    CLAUDE_CODE_API_KEY_VARIABLE
                } else {
                    variable
                };
                requirement.declared && offers_name(requirement, OsStr::new(name))
            }) else {
                return Ok((self.fallback(requirement, environment), None, None));
            };
            service
        } else {
            provider.as_str()
        };
        let resolved = tokens.resolve(token_provider, side)?;
        let mut key = None;
        let pick = match resolved.token {
            Some((held, material)) => {
                let source = match &held.issuer {
                    Issuer::Grant(id) => CredentialPickSource::Credential {
                        credential_id: Some(id.clone()),
                    },
                    Issuer::ConnectionAuthorization(id) => CredentialPickSource::OrgIntegration {
                        authorization_id: id.clone(),
                    },
                    Issuer::IntegrationToken(id) => {
                        if key_service(provider).is_some() {
                            key = Some(StepKey {
                                token_id: id.clone(),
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
                            offers_name(requirement, name)
                                && (provider != IntegrationProvider::ClaudeCode
                                    || name == OsStr::new(CLAUDE_CODE_API_KEY_VARIABLE))
                        }),
                    ),
                }
                Some(StepCredentialPick {
                    source,
                    side: Some(held.side),
                })
            }
            None => self
                .declared_host(requirement, environment)
                .or_else(|| self.fallback(requirement, environment)),
        };
        Ok((pick, resolved.failure, key))
    }
}

fn native_agent(provider: IntegrationProvider) -> Option<(AgentLoginProvider, &'static str)> {
    match provider {
        IntegrationProvider::Codex => Some((AgentLoginProvider::Codex, CODEX_LOGIN_VARIABLE)),
        IntegrationProvider::ClaudeCode => {
            Some((AgentLoginProvider::ClaudeCode, CLAUDE_CODE_LOGIN_VARIABLE))
        }
        _ => None,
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
    } else if let Some(GrantTokenFailure::Refused(refusal)) = failure {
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
    fn resolve(&self, request: StepCredentialRequest) -> io::Result<StepCredentialEnvironment> {
        let tokens = self
            .tokens
            .upgrade()
            .ok_or_else(super::grant_token::hold_ended)?;
        tokens.ensure_active()?;
        let native_requested = request.requirements.iter().any(|requirement| {
            native_agent(requirement.provider)
                .is_some_and(|(_, variable)| wants_native(requirement, variable))
        });
        let logins = if native_requested {
            self.native_logins()
        } else {
            Vec::new()
        };
        let mut environment = StepCredentialEnvironment::new();
        let step = (request.workflow_path.clone(), request.step.clone());
        tokens.picks.keys().remove(&step);
        let mut step_keys = BTreeMap::new();
        for requirement in &request.requirements {
            let history = tokens
                .picks
                .history(&request.workflow_path, requirement.provider);
            let mut history = history.lock().unwrap_or_else(PoisonError::into_inner);
            let (picked, failure, key) =
                self.resolve_provider(&tokens, requirement, &logins, &mut environment)?;
            if let Some(key) = key {
                step_keys.insert(requirement.provider, key);
            }
            if record_pick(
                &mut history,
                requirement.side,
                &request.step,
                picked,
                failure,
            ) {
                tokens.picks.changed.notify_one();
            }
        }
        tokens.ensure_active()?;
        if !step_keys.is_empty() {
            tokens.picks.keys().insert(step, step_keys);
        }
        Ok(environment)
    }

    fn observe(&self, observation: StepCredentialObservation) -> bool {
        let Some(service) = key_service(observation.provider) else {
            return false;
        };
        let Some(tokens) = self.tokens.upgrade() else {
            return false;
        };
        let step = (observation.workflow_path, observation.step);
        let key = tokens
            .picks
            .keys()
            .get(&step)
            .and_then(|keys| keys.get(&observation.provider))
            .cloned();
        let Some(key) = key else {
            return false;
        };
        let outcome = match observation.outcome {
            StepCredentialOutcome::Accepted | StepCredentialOutcome::Other => return true,
            StepCredentialOutcome::Refused => TokenFailureOutcome::Refused,
            StepCredentialOutcome::Exhausted { resets_at } => {
                TokenFailureOutcome::Exhausted { resets_at }
            }
        };
        tokens.report_key_failure(service, key.token_id, key.version, outcome);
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
