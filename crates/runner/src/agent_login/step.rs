use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::io;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};

use tokio::sync::Notify;
use useful_execution::{
    EnvironmentSnapshot, IntegrationAs, IntegrationProvider, StepCredentialEnvironment,
    StepCredentialRequest, StepCredentialResolver,
};

use super::blocked::AdmittedMode;
use super::cloud::{
    CredentialPick, CredentialPickReason, CredentialPickSource, GrantTokenFailure, IssuedTokenSide,
    Issuer, MAXIMUM_CREDENTIAL_PICKS,
};
use super::directory::LoginDirectory;
use super::grant_token::{AssignmentGrantTokens, StepTokens};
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

    fn history(&self, workflow: &str, provider: IntegrationProvider) -> HistorySlot {
        let mut histories = self.histories();
        Arc::clone(
            histories
                .entry((workflow.to_owned(), provider))
                .or_default(),
        )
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
}

impl StepResolver {
    pub(super) fn new(
        process: &EnvironmentSnapshot,
        directory: Option<&LoginDirectory>,
        mode: &AdmittedMode,
        tokens: &AssignmentGrantTokens,
    ) -> Option<Arc<Self>> {
        Some(Arc::new(Self {
            process: process.clone(),
            directory: directory.cloned(),
            mode: mode.clone(),
            tokens: tokens.step_tokens()?,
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
        provider: IntegrationProvider,
        environment: &mut StepCredentialEnvironment,
    ) -> Option<StepCredentialPick> {
        if self.mode != AdmittedMode::Unnamed {
            return None;
        }
        let mut used_host = false;
        for name in provider.environment_names().iter().map(OsStr::new) {
            if let Some(value) = self.process.variable(name) {
                environment.insert(name.to_owned(), value.to_owned());
                used_host = true;
            }
        }
        used_host.then_some(StepCredentialPick {
            source: CredentialPickSource::Host,
            side: None,
        })
    }

    fn resolve_provider(
        &self,
        tokens: &StepTokens,
        provider: IntegrationProvider,
        side: IntegrationAs,
        logins: &[(AddedLogin, Option<String>)],
        environment: &mut StepCredentialEnvironment,
    ) -> io::Result<(Option<StepCredentialPick>, Option<GrantTokenFailure>)> {
        if let Some(agent) = native_agent(provider) {
            let native = (side != IntegrationAs::Org)
                .then(|| logins.iter().find(|(login, _)| login.provider == agent))
                .flatten();
            let pick = match native {
                Some((login, id)) => {
                    environment.insert(login.added.0.clone(), login.added.1.clone());
                    Some(StepCredentialPick {
                        source: CredentialPickSource::Credential {
                            credential_id: id.clone(),
                        },
                        side: Some(IssuedTokenSide::Member),
                    })
                }
                None => self.fallback(provider, environment),
            };
            return Ok((pick, None));
        }
        let resolved = tokens.resolve(provider, side)?;
        let pick = match resolved.token {
            Some((held, token)) => {
                let source = match &held.issuer {
                    Issuer::Grant(id) => CredentialPickSource::Credential {
                        credential_id: Some(id.clone()),
                    },
                    Issuer::ConnectionAuthorization(id) => CredentialPickSource::OrgIntegration {
                        authorization_id: id.clone(),
                    },
                    Issuer::IntegrationToken(id) => CredentialPickSource::Token {
                        credential_id: id.clone(),
                    },
                };
                environment.extend(held.environment(&token));
                Some(StepCredentialPick {
                    source,
                    side: Some(held.side),
                })
            }
            None => self.fallback(provider, environment),
        };
        Ok((pick, resolved.failure))
    }
}

fn native_agent(provider: IntegrationProvider) -> Option<AgentLoginProvider> {
    match provider {
        IntegrationProvider::Codex => Some(AgentLoginProvider::Codex),
        IntegrationProvider::ClaudeCode => Some(AgentLoginProvider::ClaudeCode),
        _ => None,
    }
}

fn pick_priority(pick: Option<&StepCredentialPick>) -> u8 {
    match pick.map(|pick| pick.side) {
        Some(Some(IssuedTokenSide::Member)) => 3,
        Some(Some(IssuedTokenSide::Org)) => 2,
        Some(None) => 1,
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
        let native_requested = request.requirements.iter().any(|(provider, side)| {
            *side != IntegrationAs::Org && native_agent(*provider).is_some()
        });
        let logins = if native_requested {
            self.native_logins()
        } else {
            Vec::new()
        };
        let mut environment = StepCredentialEnvironment::new();
        for (provider, side) in request.requirements {
            let history = tokens.picks.history(&request.workflow_path, provider);
            let mut history = history.lock().unwrap_or_else(PoisonError::into_inner);
            let (picked, failure) =
                self.resolve_provider(&tokens, provider, side, &logins, &mut environment)?;
            if record_pick(&mut history, side, &request.step, picked, failure) {
                tokens.picks.changed.notify_one();
            }
        }
        tokens.ensure_active()?;
        Ok(environment)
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
