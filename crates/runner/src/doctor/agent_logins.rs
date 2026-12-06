use std::collections::BTreeMap;
use std::path::PathBuf;

use time::OffsetDateTime;
use useful_support::utc_now;

use super::{CheckDescriptor, DoctorCheck, Outcome, Status};
use crate::agent_login::readiness::{ReadinessDocument, readiness_path};
use crate::control_protocol::{AgentLoginReadiness, AgentLoginState};
use crate::enrollment::{RunnerHome, load_disk_space_settings, load_runner_state_path};
use crate::telemetry::io_error_class;

/// Where a doctor check that needs the runner operator configuration finds it
/// when it runs. Naming one reads nothing.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum OperatorConfigSource {
    /// The file `--config` names.
    File(PathBuf),
    /// The runner home's configuration, the home's default layout when it
    /// holds none.
    Home(RunnerHome),
}

impl OperatorConfigSource {
    /// `runnerStatePath`, read without taking the state lock or reading the
    /// state; `None` when the configuration cannot be loaded. Creates nothing.
    fn runner_state_path(&self) -> Option<PathBuf> {
        match self {
            Self::File(path) => load_runner_state_path(path).ok(),
            Self::Home(home) => match home.existing_configuration() {
                Ok(Some(path)) => load_runner_state_path(&path).ok(),
                Ok(None) => Some(home.state_path()),
                Err(_) => None,
            },
        }
    }

    /// The work root and the minimum of free space kept on its disk, read
    /// without taking the state lock or reading the state. Creates nothing.
    pub(super) fn disk_space_settings(&self) -> Result<(PathBuf, u64), ConfigUnavailable> {
        let path = match self {
            Self::File(path) => path.clone(),
            Self::Home(home) => match home.existing_configuration() {
                Ok(Some(path)) => path,
                Ok(None) => return Err(ConfigUnavailable::Absent),
                Err(_) => return Err(ConfigUnavailable::Invalid),
            },
        };
        load_disk_space_settings(&path).map_err(|_| ConfigUnavailable::Invalid)
    }
}

/// Why a check found no operator configuration to read.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum ConfigUnavailable {
    /// The runner home holds none.
    Absent,
    /// The configuration cannot be loaded.
    Invalid,
}

/// `credentials.readiness`: reads the readiness the serving runner
/// recorded beside its state. It takes no lock, contacts nothing and never
/// reads the state file, so it never sees the runner credential; the
/// readiness document holds no login material.
pub(super) struct AgentLoginsCheck {
    config: Option<OperatorConfigSource>,
}

impl AgentLoginsCheck {
    pub(super) const fn new(config: Option<OperatorConfigSource>) -> Self {
        Self { config }
    }
}

impl DoctorCheck for AgentLoginsCheck {
    fn descriptor(&self) -> CheckDescriptor {
        CheckDescriptor {
            id: "credentials.readiness",
            title: "Credential readiness",
            default: false,
        }
    }

    fn run(&self) -> Outcome {
        let Some(config) = &self.config else {
            return Outcome::fail(
                "config_required",
                "This check reads the runner's recorded readiness; set USEFUL_HOME or HOME to locate the runner home, or name the runner operator configuration with --config PATH.",
                BTreeMap::new(),
            );
        };
        let Some(state_path) = config.runner_state_path() else {
            return Outcome::fail(
                "config_invalid",
                "The runner operator configuration is invalid.",
                BTreeMap::new(),
            );
        };
        let document = match ReadinessDocument::load(&readiness_path(&state_path)) {
            Ok(Some(document)) => document,
            Ok(None) => {
                return Outcome::fail(
                    "readiness_unknown",
                    "The runner has no credential readiness record; start `useful runner serve` or run `useful runner sync`.",
                    BTreeMap::new(),
                );
            }
            // The class of the failure, never a path: `permission_denied`
            // for a document that is not the runner's private file,
            // `invalid_data` for one that is not this document.
            Err(error) => {
                return Outcome::fail(
                    "readiness_unknown",
                    "The runner's credential readiness record cannot be read.",
                    BTreeMap::from([("cause".to_owned(), io_error_class(error.kind()).to_owned())]),
                );
            }
        };

        // The readiness as the control socket reports it: every provider
        // this build knows, without the path of an install.
        let Some(readiness) = document.reported() else {
            return Outcome::fail(
                "readiness_unknown",
                "The runner's credential readiness record cannot be read.",
                BTreeMap::from([(
                    "cause".to_owned(),
                    io_error_class(std::io::ErrorKind::InvalidData).to_owned(),
                )]),
            );
        };
        readiness_outcome(&readiness, utc_now())
    }
}

/// The check's outcome for the readiness the runner recorded: it fails for
/// the first agent login Cloud holds for the runner that is not ready to use, never for
/// one in `foreign_login`, where the service's own login is in use, and never
/// for an OAuth provider's entry, which records one assignment's outcome.
fn readiness_outcome(readiness: &AgentLoginReadiness, now: OffsetDateTime) -> Outcome {
    let mut details = BTreeMap::new();
    for entry in &readiness.providers {
        let provider = entry.provider.as_str();
        // An OAuth provider's `not_delivered` is implied, as before.
        if entry.state != AgentLoginState::NotDelivered {
            details.insert(provider.to_owned(), entry.state.as_str().to_owned());
        }
        let status = entry.credential_status_at(now);
        details.insert(
            format!("{provider}_runner_state"),
            status.runner_state.as_str().to_owned(),
        );
        details.insert(
            format!("{provider}_next_action"),
            status.next_action.as_str().to_owned(),
        );
        // An OAuth provider's entry of an ended assignment names its run and
        // that end where it records them.
        for (suffix, value) in [("run_id", &entry.run_id), ("ended_at", &entry.ended_at)] {
            if let Some(value) = value {
                details.insert(format!("{provider}_{suffix}"), value.clone());
            }
        }
        // Where the provider's credential comes from, where the entry
        // records it.
        if let Some(source) = entry.source {
            details.insert(format!("{provider}_source"), source.as_str().to_owned());
        }
    }
    for login in &readiness.logins {
        let id = &login.credential_id;
        details.insert(id.clone(), login.state.as_str().to_owned());
        let status = login.as_provider_readiness().credential_status_at(now);
        details.insert(
            format!("{id}_runner_state"),
            status.runner_state.as_str().to_owned(),
        );
        details.insert(
            format!("{id}_next_action"),
            status.next_action.as_str().to_owned(),
        );
        if let Some(generation) = login.generation {
            details.insert(format!("{id}_generation"), generation.to_string());
        }
        if let Some(at) = &login.resets_at {
            details.insert(format!("{id}_resets_at"), at.clone());
        }
    }
    for sign_in in &readiness.sign_ins {
        let id = &sign_in.id;
        details.insert(id.clone(), sign_in.state.as_str().to_owned());
        details.insert(format!("{id}_generation"), sign_in.generation.to_string());
        if let Some(last_use) = sign_in.last_use {
            let last_use = match last_use {
                crate::AgentLoginUse::Accepted => "accepted",
                crate::AgentLoginUse::Refused => "refused",
                crate::AgentLoginUse::Exhausted => "exhausted",
            };
            details.insert(format!("{id}_last_use"), last_use.to_owned());
        }
        for (name, value) in [
            ("login_expires_at", &sign_in.login_expires_at),
            ("last_use_at", &sign_in.last_use_at),
            ("resets_at", &sign_in.resets_at),
        ] {
            if let Some(value) = value {
                details.insert(format!("{id}_{name}"), value.clone());
            }
        }
    }
    if let Some((login, code)) = readiness
        .logins
        .iter()
        .find_map(|entry| Some((entry, entry.failure_code_at(now)?)))
    {
        let id = &login.credential_id;
        details.insert("credential_id".to_owned(), id.clone());
        let message = match code {
            "refused" => format!("Codex credential {id} was refused at its last use."),
            "exhausted" => match &login.resets_at {
                Some(at) => {
                    format!("Codex credential {id} reached a usage limit that resets at {at}.")
                }
                None => format!(
                    "Codex credential {id} reached a usage limit with no reported reset time."
                ),
            },
            _ => format!("Codex credential {id} needs attention ({code})."),
        };
        return Outcome {
            status: Status::Fail,
            code,
            message,
            details,
        };
    }
    if let Some((entry, code)) = readiness
        .providers
        .iter()
        .find_map(|entry| Some((entry, entry.failure_code_at(now)?)))
    {
        details.insert("provider".to_owned(), entry.provider.as_str().to_owned());
        // A provider's entry records no use: each login and sign-in records its own.
        let provider = entry.provider.as_str();
        return Outcome {
            status: Status::Fail,
            code,
            message: format!("The {provider} login Cloud holds for the runner is not ready."),
            details,
        };
    }
    if let Some((sign_in, code)) = readiness
        .sign_ins
        .iter()
        .find_map(|entry| Some((entry, entry.failure_code_at(now)?)))
    {
        details.insert("sign_in".to_owned(), sign_in.id.clone());
        return Outcome {
            status: Status::Fail,
            code,
            message: format!(
                "Claude Code sign-in {} needs attention ({code}).",
                sign_in.id
            ),
            details,
        };
    }
    let any_login = |state| {
        readiness
            .providers
            .iter()
            .any(|entry| !entry.provider.is_brokered() && entry.state == state)
    };
    let message = if any_login(AgentLoginState::Ready) || !readiness.sign_ins.is_empty() {
        "Every login Cloud holds for the runner is ready."
    } else if any_login(AgentLoginState::ForeignLogin) {
        "The runner's service uses its own login, and every login Cloud holds for the runner passes its check."
    } else {
        "Cloud holds no login for the runner."
    };
    Outcome {
        status: Status::Pass,
        code: "ok",
        message: message.to_owned(),
        details,
    }
}

#[cfg(test)]
mod tests {
    use super::{OffsetDateTime, readiness_outcome};
    use crate::control_protocol::{
        AgentLoginProvider, AgentLoginReadiness, AgentLoginState, AgentLoginUse,
        CodexLoginReadiness, EarlierSelection, ProviderReadiness, SignInReadiness, SignInState,
    };
    use crate::doctor::Status;

    fn entry(provider: AgentLoginProvider, state: AgentLoginState) -> ProviderReadiness {
        ProviderReadiness {
            provider,
            state,
            credential_id: None,
            generation: None,
            checked_at: Some("2026-11-12T01:00:00Z".to_owned()),
            installed_at: None,
            installation_id: None,
            expires_at: None,
            earlier_selection: EarlierSelection,
            last_use: None,
            last_use_at: None,
            resets_at: None,
            run_id: None,
            ended_at: None,
            source: None,
        }
    }

    #[test]
    fn the_check_passes_with_an_oauth_entry_cloud_did_not_answer() {
        let readiness = AgentLoginReadiness {
            logins: Vec::new(),
            sign_ins: Vec::new(),
            declarations: Vec::new(),
            updated_at: "2026-11-12T01:00:00Z".to_owned(),
            providers: vec![
                entry(AgentLoginProvider::Codex, AgentLoginState::NotAuthorized),
                entry(
                    AgentLoginProvider::Github,
                    AgentLoginState::CloudUnavailable,
                ),
                entry(AgentLoginProvider::Gitlab, AgentLoginState::NeedsAttention),
                entry(AgentLoginProvider::Linear, AgentLoginState::InstallFailed),
            ],
        };

        let outcome = readiness_outcome(&readiness, OffsetDateTime::UNIX_EPOCH);

        assert_eq!(outcome.status, Status::Pass, "{outcome:?}");
        assert_eq!(outcome.code, "ok");
        // Each OAuth entry is reported with its stored state, runner state and
        // next action.
        for (provider, state, runner_state, next_action) in [
            (
                "github",
                "cloud_unavailable",
                "not_delivered",
                "sync_runner",
            ),
            ("gitlab", "needs_attention", "refused", "reconnect"),
            ("linear", "install_failed", "not_delivered", "sync_runner"),
        ] {
            let detail = |suffix: &str| {
                outcome
                    .details
                    .get(&format!("{provider}{suffix}"))
                    .map(String::as_str)
            };
            assert_eq!(detail(""), Some(state), "{outcome:?}");
            assert_eq!(detail("_runner_state"), Some(runner_state), "{outcome:?}");
            assert_eq!(detail("_next_action"), Some(next_action), "{outcome:?}");
        }

        // An installable provider in the same state still fails it.
        let mut failing = readiness;
        failing.providers[0] = entry(AgentLoginProvider::Codex, AgentLoginState::CloudUnavailable);
        let outcome = readiness_outcome(&failing, OffsetDateTime::UNIX_EPOCH);
        assert_eq!(outcome.status, Status::Fail, "{outcome:?}");
        assert_eq!(outcome.code, "cloud_unavailable");
        assert_eq!(
            outcome.details.get("provider").map(String::as_str),
            Some("codex")
        );
    }

    #[test]
    fn an_exhausted_login_reports_its_reset_and_passes_when_the_time_arrives() {
        let at = "2026-11-12T02:00:00Z";
        let reset = crate::enrollment::parse_rfc3339(at).unwrap();
        let login = "agl_01k0z6r1w8f4jy2m7q9v3x5abc";
        let sign_in = "rsi_01k0z6r1w8f4jy2m7q9v3x5abc";
        let readiness = AgentLoginReadiness {
            logins: vec![CodexLoginReadiness {
                credential_id: login.to_owned(),
                state: AgentLoginState::Ready,
                generation: Some(2),
                installed_at: Some("2026-11-12T00:00:00Z".to_owned()),
                last_use: Some(AgentLoginUse::Exhausted),
                last_use_at: Some("2026-11-12T01:00:00Z".to_owned()),
                resets_at: Some(at.to_owned()),
            }],
            sign_ins: vec![SignInReadiness {
                id: sign_in.to_owned(),
                generation: 1,
                state: SignInState::SignedIn,
                login_expires_at: None,
                last_use: None,
                last_use_at: None,
                resets_at: None,
            }],
            updated_at: "2026-11-12T01:00:00Z".to_owned(),
            providers: vec![entry(AgentLoginProvider::Codex, AgentLoginState::Ready)],
            declarations: Vec::new(),
        };

        let pending = readiness_outcome(&readiness, reset - time::Duration::seconds(1));
        assert_eq!(pending.status, Status::Fail);
        assert_eq!(pending.code, "exhausted");
        assert_eq!(pending.details["credential_id"], login);
        assert_eq!(
            pending.details[&format!("{login}_runner_state")],
            "exhausted"
        );
        assert_eq!(
            pending.details[&format!("{login}_next_action")],
            "wait_for_reset"
        );
        assert_eq!(pending.details[&format!("{login}_resets_at")], at);
        // The person reading the line learns when to come back.
        assert!(pending.message.contains(at), "{pending:?}");
        // A failing login hides no sign-in the runner holds.
        assert_eq!(pending.details[sign_in], "signed_in", "{pending:?}");
        assert_eq!(readiness_outcome(&readiness, reset).status, Status::Pass);
    }

    #[test]
    fn the_check_names_an_ended_oauth_entrys_run_and_end_and_still_passes() {
        let run_id = "run_01k0z6r1w8f4jy2m7q9v3x5abc";
        let ended_at = "2026-11-12T02:00:00Z";
        let readiness = AgentLoginReadiness {
            logins: Vec::new(),
            sign_ins: Vec::new(),
            declarations: Vec::new(),
            updated_at: ended_at.to_owned(),
            providers: vec![
                ProviderReadiness {
                    run_id: Some(run_id.to_owned()),
                    ended_at: Some(ended_at.to_owned()),
                    ..entry(AgentLoginProvider::Github, AgentLoginState::Ready)
                },
                entry(AgentLoginProvider::Gitlab, AgentLoginState::Revoked),
            ],
        };

        let outcome = readiness_outcome(&readiness, OffsetDateTime::UNIX_EPOCH);

        assert_eq!(outcome.status, Status::Pass, "{outcome:?}");
        assert_eq!(outcome.code, "ok");
        let detail = |key: &str| outcome.details.get(key).map(String::as_str);
        assert_eq!(detail("github_run_id"), Some(run_id), "{outcome:?}");
        assert_eq!(detail("github_ended_at"), Some(ended_at), "{outcome:?}");
        assert_eq!(detail("github_runner_state"), Some("unverified"));
        // An entry that records neither names neither.
        assert_eq!(detail("gitlab_run_id"), None, "{outcome:?}");
        assert_eq!(detail("gitlab_ended_at"), None, "{outcome:?}");
    }
}
