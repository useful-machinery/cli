//! The complete snapshot exchanged with Cloud at the runner sign-ins route.

use std::collections::BTreeSet;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};

use crate::agent_login::cloud::CloudFailure;
use crate::control_protocol::{MAXIMUM_SIGN_INS, SignInReadiness};

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SignInReport<'a> {
    schema_version: u32,
    sign_ins: &'a [SignInReadiness],
    sessions: &'a [SessionReport],
}

impl<'a> SignInReport<'a> {
    pub(super) const fn new(
        sign_ins: &'a [SignInReadiness],
        sessions: &'a [SessionReport],
    ) -> Self {
        Self {
            schema_version: 1,
            sign_ins,
            sessions,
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
        let mut ids = BTreeSet::new();
        for sign_in in &answer.sign_ins {
            if !useful_support::valid_typed_id(&sign_in.id, "rsi_")
                || !valid_generation(sign_in.generation)
                || !ids.insert(&sign_in.id)
            {
                return Err(CloudFailure::InvalidResponse);
            }
        }
        ids.clear();
        for session in &answer.sessions {
            if !useful_support::valid_typed_id(&session.id, "rss_")
                || !useful_support::valid_typed_id(&session.sign_in_id, "rsi_")
                || !ids.insert(&session.id)
            {
                return Err(CloudFailure::InvalidResponse);
            }
            match (&session.state, &session.sealed_code) {
                (SessionState::CodeSubmitted, Some(sealed_code))
                    if (49..=2048).contains(&sealed_code.len()) => {}
                (SessionState::Starting | SessionState::AwaitingCode, None) => {}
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
    #[serde(rename = "provider")]
    _provider: Provider,
    pub(super) generation: u64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct OpenSession {
    pub(super) id: String,
    pub(super) sign_in_id: String,
    #[serde(rename = "provider")]
    _provider: Provider,
    pub(super) method: Method,
    pub(super) sso: bool,
    pub(super) state: SessionState,
    #[serde(default, deserialize_with = "decode_sealed_code")]
    pub(super) sealed_code: Option<Vec<u8>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Provider {
    ClaudeCode,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Method {
    Claudeai,
    Console,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum SessionState {
    Starting,
    AwaitingCode,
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
