//! A member's coding agent sign-ins and short-lived sign-in sessions on runners.
use base64::{Engine as _, engine::general_purpose::STANDARD};
use reqwest::{Method, StatusCode};
use useful_support::valid_typed_id;
use zeroize::Zeroize as _;

use super::generated::{apis::principals_api, models};
use super::member_grants::{MemberGrantApi, MemberGrantFailure, SHARED_PROBLEMS, invalid};
use super::problem;
use super::resource::{
    ProblemRow, classify_problem_error, confirmed_delete, encode_material, expect_problem_status,
    mutation_request, receive_raw, serialize_body, valid_authorization_url,
    validate_json_media_type, validate_mutation_key,
};

pub use models::runner_sign_in_report::{
    LastUse as RunnerSignInLastUse, State as RunnerSignInReportState,
};
pub use models::runner_sign_in_session::{
    FailureReason as RunnerSignInSessionFailureReason, State as RunnerSignInSessionState,
};
pub use models::{
    RunnerSignIn, RunnerSignInList, RunnerSignInMethod, RunnerSignInProvider, RunnerSignInReport,
    RunnerSignInSession,
};

impl models::credential_removal::State {
    /// The removal state's wire name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CredentialRemovalStateNotDelivered => "not_delivered",
            Self::CredentialRemovalStatePending => "pending",
            Self::CredentialRemovalStateConfirmed => "confirmed",
        }
    }
}

/// A refusal specific to the member's runner sign-in sessions.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RunnerSignInRefusal {
    RunnerUnavailable,
    SessionConflict,
    SessionNotFound,
}

const SIGN_IN_PROBLEMS: [ProblemRow<MemberGrantFailure>; 6] = [
    (
        StatusCode::NOT_FOUND,
        problem::GRANT_RUNNER_NOT_FOUND,
        MemberGrantFailure::RunnerNotFound,
    ),
    (
        StatusCode::CONFLICT,
        "https://api.usefulmachinery.com/problems/credential-runner-unavailable",
        MemberGrantFailure::RunnerSignInRefused(RunnerSignInRefusal::RunnerUnavailable),
    ),
    (
        StatusCode::CONFLICT,
        "https://api.usefulmachinery.com/problems/credential-session-conflict",
        MemberGrantFailure::RunnerSignInRefused(RunnerSignInRefusal::SessionConflict),
    ),
    (
        StatusCode::CONFLICT,
        problem::QUANTITY_LIMIT_REACHED,
        MemberGrantFailure::LimitReached,
    ),
    (
        StatusCode::NOT_FOUND,
        "https://api.usefulmachinery.com/problems/credential-session-not-found",
        MemberGrantFailure::RunnerSignInRefused(RunnerSignInRefusal::SessionNotFound),
    ),
    (
        StatusCode::NOT_FOUND,
        problem::GRANT_NOT_FOUND,
        MemberGrantFailure::GrantNotFound,
    ),
];

const SESSIONS: &str = "runner-sign-in-sessions";
const SIGN_INS: &str = "runner-sign-ins";

fn problems() -> impl Iterator<Item = &'static ProblemRow<MemberGrantFailure>> {
    SHARED_PROBLEMS.iter().chain(&SIGN_IN_PROBLEMS)
}

impl MemberGrantApi {
    /// Starts a coding agent sign-in or reads the same session on replay.
    pub fn create_runner_sign_in_session(
        &self,
        runner: &str,
        provider: RunnerSignInProvider,
        method: RunnerSignInMethod,
        sso: Option<bool>,
        key: &str,
    ) -> Result<RunnerSignInSession, MemberGrantFailure> {
        let body = serialize_body(&models::CreateRunnerSignInSessionRequest {
            runner_id: runner.to_owned(),
            provider,
            method: Some(method),
            sso,
        })?;
        let session: RunnerSignInSession = self.post(
            &self.route_with_version("v2", ["me", SESSIONS]),
            key,
            &body,
            &[StatusCode::CREATED],
            problems(),
        )?;
        if session.runner_id != runner
            || session.provider != provider
            || session.method != method
            || session.sso != sso.unwrap_or_default()
            || !valid_session(&session)
        {
            return Err(invalid());
        }
        Ok(session)
    }

    /// Reads the current state of the member's sign-in session.
    pub fn get_runner_sign_in_session(
        &self,
        id: &str,
    ) -> Result<RunnerSignInSession, MemberGrantFailure> {
        let session = principals_api::get_runner_sign_in_session(&self.configuration, id)
            .map_err(|error| classify_problem_error(error, problems()))?;
        named_session(session, id)
    }

    /// Cancels a pending sign-in session and returns its final state.
    pub fn cancel_runner_sign_in_session(
        &self,
        id: &str,
        key: &str,
    ) -> Result<RunnerSignInSession, MemberGrantFailure> {
        let response = receive_raw(mutation_request(
            &self.configuration,
            Method::DELETE,
            &self.route_with_version("v2", ["me", SESSIONS, id]),
            key,
        ))?;
        let response = expect_problem_status(response, StatusCode::OK, problems())?;
        validate_mutation_key(&response.headers, key)?;
        validate_json_media_type(&response.headers)?;
        let session: RunnerSignInSession =
            serde_json::from_slice(&response.body).map_err(|_| invalid())?;
        if matches!(
            session.state,
            RunnerSignInSessionState::Starting
                | RunnerSignInSessionState::AwaitingCode
                | RunnerSignInSessionState::AwaitingApproval
                | RunnerSignInSessionState::CodeSubmitted
        ) {
            return Err(invalid());
        }
        named_session(session, id)
    }

    /// Submits the code already sealed to the session's one-time runner key.
    pub fn submit_runner_sign_in_code(
        &self,
        id: &str,
        sealed_code: &[u8],
        key: &str,
    ) -> Result<RunnerSignInSession, MemberGrantFailure> {
        if !(49..=2048).contains(&sealed_code.len()) {
            return Err(MemberGrantFailure::InvalidInput);
        }
        let sealed_code = encode_material(sealed_code);
        let mut request = models::SubmitRunnerSignInCodeRequest::new(sealed_code.to_string());
        let body = serialize_body(&request);
        request.sealed_code.zeroize();
        let session = self.post(
            &self.route_with_version("v2", ["me", SESSIONS, id, "code"]),
            key,
            &body?,
            &[StatusCode::OK],
            problems(),
        )?;
        named_session(session, id)
    }

    /// One page of the member's sign-ins, including ended sign-ins.
    pub fn list_runner_sign_ins(
        &self,
        limit: Option<i32>,
        cursor: Option<&str>,
    ) -> Result<RunnerSignInList, MemberGrantFailure> {
        let page = principals_api::list_runner_sign_ins(&self.configuration, limit, cursor)
            .map_err(|error| classify_problem_error(error, problems()))?;
        if !page.items.iter().all(valid_sign_in)
            || page.next_cursor.as_deref().is_some_and(str::is_empty)
        {
            return Err(invalid());
        }
        Ok(page)
    }

    /// Reads the member's sign-in, including the runner's current report if it has one.
    pub fn get_runner_sign_in(&self, id: &str) -> Result<RunnerSignIn, MemberGrantFailure> {
        let sign_in = principals_api::get_runner_sign_in(&self.configuration, id)
            .map_err(|error| classify_problem_error(error, problems()))?;
        if sign_in.id != id || !valid_sign_in(&sign_in) {
            return Err(invalid());
        }
        Ok(sign_in)
    }

    /// Ends the member's sign-in and asks its runner to remove it.
    pub fn end_runner_sign_in(&self, id: &str, key: &str) -> Result<(), MemberGrantFailure> {
        confirmed_delete(
            &self.configuration,
            &self.route_with_version("v2", ["me", SIGN_INS, id]),
            key,
            problems(),
        )
    }
}

fn named_session(
    session: RunnerSignInSession,
    id: &str,
) -> Result<RunnerSignInSession, MemberGrantFailure> {
    if session.id != id || !valid_session(&session) {
        return Err(invalid());
    }
    Ok(session)
}

fn valid_session(session: &RunnerSignInSession) -> bool {
    use RunnerSignInMethod as Method;
    use RunnerSignInProvider as Provider;
    use RunnerSignInSessionState as State;

    let has_code_exchange = matches!(session.state, State::AwaitingCode | State::CodeSubmitted);
    let awaits_approval = session.state == State::AwaitingApproval;
    valid_typed_id(&session.id, "rss_")
        && valid_typed_id(&session.runner_id, "rnr_")
        && match session.provider {
            Provider::ClaudeCode => matches!(session.method, Method::Claudeai | Method::Console),
            Provider::Codex => {
                !session.sso && matches!(session.method, Method::DeviceCode | Method::Browser)
            }
        }
        && (!awaits_approval || session.method == Method::DeviceCode)
        && (!has_code_exchange || session.method != Method::DeviceCode)
        && !session.created_at.is_empty()
        && !session.expires_at.is_empty()
        && (session.state == State::Failed) == session.failure_reason.is_some()
        && (session.state == State::Completed) == session.sign_in_id.is_some()
        && session
            .sign_in_id
            .as_deref()
            .is_none_or(|id| valid_typed_id(id, "rsi_"))
        && (has_code_exchange || awaits_approval) == session.authorization_url.is_some()
        && has_code_exchange == session.runner_public_key.is_some()
        && awaits_approval == session.user_code.is_some()
        && session.authorization_url.as_deref().is_none_or(|address| {
            address.chars().count() <= 2048 && valid_authorization_url(address)
        })
        && session.runner_public_key.as_deref().is_none_or(|key| {
            key.len() == 44 && STANDARD.decode(key).is_ok_and(|bytes| bytes.len() == 32)
        })
        && session.user_code.as_deref().is_none_or(|code| {
            (1..=64).contains(&code.len()) && code.bytes().all(|byte| byte.is_ascii_graphic())
        })
}

fn valid_sign_in(sign_in: &RunnerSignIn) -> bool {
    valid_typed_id(&sign_in.id, "rsi_")
        && valid_typed_id(&sign_in.runner_id, "rnr_")
        && valid_typed_id(&sign_in.organization_id, "org_")
        && !sign_in.runner_name.is_empty()
        && !sign_in.signed_in_at.is_empty()
        && sign_in.generation >= 1
        && sign_in.owner == models::CredentialOwner::CredentialOwnerMember
        && sign_in.custody == models::CredentialCustody::CredentialCustodyFacilitated
        && sign_in.audience == models::CredentialAudience::CredentialAudienceOwnerRuns
}

#[cfg(test)]
#[allow(
    clippy::disallowed_macros,
    clippy::unwrap_used,
    reason = "runner sign-in client unit tests use Rust test assertions"
)]
mod tests {
    use super::*;
    use crate::HttpTransportPolicy;
    use crate::resource::{classify_problem, problem_fixture};
    use serde_json::{Value, json};
    use useful_test_support::ScriptedHttpServer;

    const SESSION: &str = "rss_01k0z6r1w8f4jy2m7q9v3x5abc";
    const SIGN_IN: &str = "rsi_01k0z6r1w8f4jy2m7q9v3x5abc";
    const RUNNER: &str = "rnr_01k0z6r1w8f4jy2m7q9v3x5abc";
    const KEY: &str = "fixture-key";

    #[test]
    fn each_runner_sign_in_refusal_maps_to_one_outcome() {
        use MemberGrantFailure as F;
        use RunnerSignInRefusal as R;

        for (status, slug, expected) in [
            (404, "credential-runner-not-found", F::RunnerNotFound),
            (
                409,
                "credential-runner-unavailable",
                F::RunnerSignInRefused(R::RunnerUnavailable),
            ),
            (
                409,
                "credential-session-conflict",
                F::RunnerSignInRefused(R::SessionConflict),
            ),
            (409, "quantity-limit-reached", F::LimitReached),
            (
                404,
                "credential-session-not-found",
                F::RunnerSignInRefused(R::SessionNotFound),
            ),
            (404, "credential-not-found", F::GrantNotFound),
            (404, "not-found", invalid()),
        ] {
            assert_eq!(
                classify_problem(
                    StatusCode::from_u16(status).unwrap(),
                    &problem_fixture(status, slug),
                    None,
                    problems(),
                ),
                expected,
                "{status} {slug}",
            );
        }
    }

    fn exchange<T>(
        status: &str,
        body: &Value,
        call: impl FnOnce(&MemberGrantApi) -> T,
    ) -> (T, String) {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let body = body.to_string();
        let server = ScriptedHttpServer::respond(
            format!(
                "HTTP/1.1 {status}\r\nIdempotency-Key: {KEY}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
            .into_bytes(),
        );
        let api = MemberGrantApi::new(
            &server.api_url,
            "fixture-token",
            HttpTransportPolicy::AllowInsecureHttp,
        )
        .unwrap();
        let result = call(&api);
        (result, server.finish_one())
    }

    // Inline copies of the public API fixtures keep these tests usable in the public CLI tree.
    fn awaiting_session() -> Value {
        json!({
            "id": SESSION,
            "runnerId": RUNNER,
            "provider": "claude_code",
            "method": "claudeai",
            "sso": false,
            "createdAt": "2026-12-01T01:02:03Z",
            "expiresAt": "2026-12-01T01:12:03Z",
            "state": "awaiting_code",
            "authorizationUrl": "https://claude.ai/oauth/authorize",
            "runnerPublicKey": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="
        })
    }

    fn active_sign_in() -> Value {
        json!({
            "id": SIGN_IN,
            "organizationId": "org_01k0z6r1w8f4jy2m7q9v3x5abc",
            "runnerId": RUNNER,
            "runnerName": "build-1",
            "provider": "claude_code",
            "generation": 2,
            "state": "active",
            "owner": "member",
            "custody": "facilitated",
            "audience": "owner_runs",
            "signedInAt": "2026-12-01T01:02:03Z"
        })
    }

    #[test]
    fn a_session_with_inconsistent_fields_is_an_invalid_response() {
        let create = |body: &Value| {
            exchange("201 Created", body, |api| {
                api.create_runner_sign_in_session(
                    RUNNER,
                    RunnerSignInProvider::ClaudeCode,
                    RunnerSignInMethod::Claudeai,
                    None,
                    KEY,
                )
            })
            .0
        };
        let result = create(&awaiting_session());
        assert_eq!(result.unwrap().runner_id, RUNNER);
        for (field, value) in [
            ("id", json!(SIGN_IN)),
            ("runnerId", json!("rnr_01k0z6r1w8f4jy2m7q9v3x5abd")),
            (
                "runnerPublicKey",
                json!("AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE"),
            ),
            ("state", json!("expired")),
            ("method", json!("console")),
            ("sso", json!(true)),
            (
                "authorizationUrl",
                json!("https://claude.ai@example.test/oauth/authorize"),
            ),
        ] {
            let mut session = awaiting_session();
            session[field] = value;
            let result = create(&session);
            assert_eq!(result.unwrap_err(), invalid(), "{field}");
        }
    }

    #[test]
    fn approval_requires_the_device_address_and_code_without_a_runner_key() {
        let mut approval = awaiting_session();
        approval["provider"] = json!("codex");
        approval["method"] = json!("device_code");
        approval["state"] = json!("awaiting_approval");
        approval["authorizationUrl"] = json!("https://auth.openai.com/codex/device");
        approval["userCode"] = json!("ABCD-E5FG");
        let runner_key = approval
            .as_object_mut()
            .unwrap()
            .remove("runnerPublicKey")
            .unwrap();
        let get = |body: &Value| {
            exchange("200 OK", body, |api| {
                api.get_runner_sign_in_session(SESSION)
            })
            .0
        };
        assert_eq!(
            get(&approval).unwrap().state,
            RunnerSignInSessionState::AwaitingApproval
        );

        let mut with_key = approval.clone();
        with_key["runnerPublicKey"] = runner_key;
        assert_eq!(get(&with_key).unwrap_err(), invalid());
        let mut without_code = approval.clone();
        without_code.as_object_mut().unwrap().remove("userCode");
        assert_eq!(get(&without_code).unwrap_err(), invalid());
        let mut starting = approval;
        starting["state"] = json!("starting");
        starting.as_object_mut().unwrap().remove("authorizationUrl");
        assert_eq!(get(&starting).unwrap_err(), invalid());
    }

    #[test]
    fn a_sign_in_with_an_inconsistent_identity_or_custody_is_an_invalid_response() {
        let (result, _) = exchange("200 OK", &active_sign_in(), |api| {
            api.get_runner_sign_in(SIGN_IN)
        });
        assert_eq!(result.unwrap().id, SIGN_IN);
        for (field, value) in [
            ("id", SESSION),
            ("owner", "organization"),
            ("custody", "brokered"),
            ("audience", "all_runs"),
        ] {
            let mut sign_in = active_sign_in();
            sign_in[field] = json!(value);
            let (result, _) = exchange("200 OK", &sign_in, |api| api.get_runner_sign_in(SIGN_IN));
            assert_eq!(result.unwrap_err(), invalid(), "{field}");
        }
    }

    #[test]
    fn submits_sealed_code_as_standard_padded_base64() {
        let mut session = awaiting_session();
        session["state"] = json!("code_submitted");
        let (result, request) = exchange("200 OK", &session, |api| {
            api.submit_runner_sign_in_code(SESSION, &[0xfb; 49], KEY)
        });
        assert_eq!(
            result.unwrap().state,
            RunnerSignInSessionState::CodeSubmitted
        );
        assert_eq!(
            request.lines().next(),
            Some(
                format!("POST /api/v2/me/runner-sign-in-sessions/{SESSION}/code HTTP/1.1").as_str()
            )
        );
        assert!(
            request
                .lines()
                .any(|line| line.eq_ignore_ascii_case("idempotency-key: fixture-key"))
        );
        let (_, body) = request.split_once("\r\n\r\n").unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(body).unwrap(),
            json!({ "sealedCode": format!("{}+w==", "+/v7".repeat(16)) })
        );
    }
}
