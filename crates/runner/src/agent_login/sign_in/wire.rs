//! The complete snapshot exchanged with Cloud at the runner sign-ins route.

use std::collections::{BTreeMap, BTreeSet};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};

use crate::agent_login::cloud::CloudFailure;
use crate::control_protocol::{
    AgentLoginProvider, AgentLoginUse, MAXIMUM_SIGN_INS, SignInReadiness, SignInState,
};

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SignInReport<'a> {
    schema_version: u32,
    sign_ins: Vec<HeldSignIn<'a>>,
    sessions: &'a [SessionReport],
}

impl<'a> SignInReport<'a> {
    pub(super) fn new(sign_ins: &'a [SignInReadiness], sessions: &'a [SessionReport]) -> Self {
        Self {
            schema_version: 1,
            sign_ins: sign_ins.iter().map(HeldSignIn::from).collect(),
            sessions,
        }
    }
}

/// Cloud already knows the agent for each sign-in ID.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct HeldSignIn<'a> {
    id: &'a str,
    generation: u64,
    state: SignInState,
    #[serde(skip_serializing_if = "Option::is_none")]
    login_expires_at: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    last_use: Option<AgentLoginUse>,
    #[serde(skip_serializing_if = "Option::is_none")]
    last_use_at: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    resets_at: Option<&'a str>,
}

impl<'a> From<&'a SignInReadiness> for HeldSignIn<'a> {
    fn from(readiness: &'a SignInReadiness) -> Self {
        Self {
            id: &readiness.id,
            generation: readiness.generation,
            state: readiness.state,
            login_expires_at: readiness.login_expires_at.as_deref(),
            last_use: readiness.last_use,
            last_use_at: readiness.last_use_at.as_deref(),
            resets_at: readiness.resets_at.as_deref(),
        }
    }
}

#[derive(Serialize)]
pub(super) struct SessionReport {
    pub(super) id: String,
    #[serde(flatten)]
    pub(super) progress: SessionProgress,
}

#[derive(Clone, Serialize)]
#[serde(
    tag = "state",
    rename_all = "snake_case",
    rename_all_fields = "camelCase"
)]
pub(super) enum SessionProgress {
    AwaitingCode {
        authorization_url: String,
        runner_public_key: String,
    },
    AwaitingApproval {
        authorization_url: String,
        user_code: String,
    },
    Completed,
    Failed {
        failure_reason: FailureReason,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum FailureReason {
    ProgramUnavailable,
    StartFailed,
    CodeRejected,
    SignInIncomplete,
}

impl FailureReason {
    /// The reason as Cloud reads it.
    pub(super) const fn as_str(self) -> &'static str {
        match self {
            Self::ProgramUnavailable => "program_unavailable",
            Self::StartFailed => "start_failed",
            Self::CodeRejected => "code_rejected",
            Self::SignInIncomplete => "sign_in_incomplete",
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct SignInAnswer {
    schema_version: u32,
    pub(super) sign_ins: Vec<DesiredSignIn>,
    pub(super) sessions: Vec<OpenSession>,
}

impl SignInAnswer {
    pub(crate) fn decode(body: &[u8]) -> Result<Self, CloudFailure> {
        let answer: Self =
            serde_json::from_slice(body).map_err(|_| CloudFailure::InvalidResponse)?;
        if answer.schema_version != 1
            || answer.sign_ins.len() > MAXIMUM_SIGN_INS
            || answer.sessions.len() > 16
        {
            return Err(CloudFailure::InvalidResponse);
        }
        let mut providers = BTreeMap::new();
        for sign_in in &answer.sign_ins {
            if !useful_support::valid_typed_id(&sign_in.id, "rsi_")
                || !valid_generation(sign_in.generation)
                || providers
                    .insert(sign_in.id.as_str(), sign_in.provider)
                    .is_some()
            {
                return Err(CloudFailure::InvalidResponse);
            }
        }
        let mut ids = BTreeSet::new();
        for session in &answer.sessions {
            if !useful_support::valid_typed_id(&session.id, "rss_")
                || !useful_support::valid_typed_id(&session.sign_in_id, "rsi_")
                || !ids.insert(&session.id)
                || session.method.provider() != session.provider
                || (session.sso && session.provider == Provider::Codex)
                || providers
                    .get(session.sign_in_id.as_str())
                    .is_some_and(|provider| *provider != session.provider)
            {
                return Err(CloudFailure::InvalidResponse);
            }
            match (&session.state, &session.sealed_code) {
                (SessionState::CodeSubmitted, Some(sealed_code))
                    if (49..=2048).contains(&sealed_code.len()) => {}
                (
                    SessionState::Starting
                    | SessionState::AwaitingCode
                    | SessionState::AwaitingApproval,
                    None,
                ) => {}
                _ => return Err(CloudFailure::InvalidResponse),
            }
        }
        Ok(answer)
    }
}

pub(in crate::agent_login) fn valid_generation(generation: u64) -> bool {
    generation > 0 && i64::try_from(generation).is_ok()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct DesiredSignIn {
    pub(super) id: String,
    pub(super) provider: Provider,
    pub(super) generation: u64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct OpenSession {
    pub(super) id: String,
    pub(super) sign_in_id: String,
    pub(super) provider: Provider,
    pub(super) method: Method,
    pub(super) sso: bool,
    pub(super) state: SessionState,
    #[serde(default, deserialize_with = "decode_sealed_code")]
    pub(super) sealed_code: Option<Vec<u8>>,
}

#[derive(Clone, Copy, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub(super) enum Provider {
    ClaudeCode,
    Codex,
}

impl Provider {
    pub(super) fn named(name: &str) -> Option<Self> {
        match AgentLoginProvider::named(name) {
            Some(AgentLoginProvider::ClaudeCode) => Some(Self::ClaudeCode),
            Some(AgentLoginProvider::Codex) => Some(Self::Codex),
            _ => None,
        }
    }

    pub(super) fn as_str(self) -> &'static str {
        AgentLoginProvider::from(self).as_str()
    }
}

impl From<Provider> for AgentLoginProvider {
    fn from(provider: Provider) -> Self {
        match provider {
            Provider::ClaudeCode => Self::ClaudeCode,
            Provider::Codex => Self::Codex,
        }
    }
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Method {
    Claudeai,
    Console,
    DeviceCode,
    Browser,
}

impl Method {
    const fn provider(self) -> Provider {
        match self {
            Self::Claudeai | Self::Console => Provider::ClaudeCode,
            Self::DeviceCode | Self::Browser => Provider::Codex,
        }
    }
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum SessionState {
    Starting,
    AwaitingCode,
    AwaitingApproval,
    CodeSubmitted,
}

fn decode_sealed_code<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Vec<u8>>, D::Error> {
    let encoded = String::deserialize(deserializer)?;
    STANDARD
        .decode(encoded)
        .map(Some)
        .map_err(serde::de::Error::custom)
}
