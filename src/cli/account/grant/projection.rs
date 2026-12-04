//! The member's view of a credential: what Cloud's API returns for a grant and its authorizations,
//! mapped to one runner state and one next action, with the command or step that next action names.
//! `useful account credential list` prints it; Cloud's API carries the facts only.

use std::collections::BTreeMap;
use std::io::{self, Write};

use serde::Serialize;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

use useful_api::{
    AgentLoginReportState, Grant, GrantReport, MemberGrant, MemberGrantAuthorization,
    MemberGrantKind, MemberGrantState, RunnerSignIn, RunnerSignInLastUse, RunnerSignInReportState,
    ServedGrantProvider,
};
use useful_runner::CredentialKind;
use useful_support::{CredentialStatus, NextAction, RunnerCredentialState};

/// The status of a grant's authorization in force, or of the grant when it has none
/// (`authorization` is `None`), as its owner reads it. An OAuth grant is `ready` on each
/// runner it is authorized for while it is `active`; Cloud issues its tokens per run.
pub(in crate::cli) fn grant_authorization_status(
    grant: &MemberGrant,
    authorization: Option<&MemberGrantAuthorization>,
) -> CredentialStatus {
    status_from_report(grant, authorization.map(|auth| auth.report.as_deref()))
}

/// How the owner's grant reaches a runner.
#[derive(Clone, Copy, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub(in crate::cli) enum Access {
    Direct,
    Pool,
    Both,
}

impl Access {
    pub(in crate::cli) const fn as_str(self) -> &'static str {
        match self {
            Self::Direct => "direct",
            Self::Pool => "pool",
            Self::Both => "both",
        }
    }
}

/// The single hold both authorization targets describe for the same runner.
pub(in crate::cli) struct GrantRunner<'a> {
    pub(in crate::cli) access: Access,
    pub(in crate::cli) report: Option<&'a GrantReport>,
    pub(in crate::cli) conflict: bool,
}

impl<'a> GrantRunner<'a> {
    pub(in crate::cli) fn status(&self, grant: &MemberGrant) -> CredentialStatus {
        if self.conflict && grant.state != MemberGrantState::CredentialStateRevoked {
            return CredentialStatus {
                runner_state: RunnerCredentialState::NotDelivered,
                next_action: NextAction::ResolveRunnerConflict,
            };
        }
        status_from_report(grant, Some(self.report))
    }

    pub(in crate::cli) fn resets_at(&self) -> Option<&'a str> {
        self.report.and_then(|report| report.resets_at.as_deref())
    }
}

pub(in crate::cli) fn grant_runners(grant: &MemberGrant) -> BTreeMap<&str, GrantRunner<'_>> {
    let mut runners: BTreeMap<_, _> = grant
        .authorizations
        .iter()
        .filter_map(|auth| {
            Some((
                auth.runner_id.as_deref()?,
                GrantRunner {
                    access: Access::Direct,
                    report: auth.report.as_deref(),
                    conflict: false,
                },
            ))
        })
        .collect();
    for runner in grant
        .authorizations
        .iter()
        .filter_map(|auth| auth.runners.as_deref())
        .flatten()
    {
        runners
            .entry(runner.runner_id.as_str())
            .and_modify(|entry| entry.access = Access::Both)
            .or_insert_with(|| GrantRunner {
                access: Access::Pool,
                report: runner.report.as_deref(),
                conflict: runner.conflict == Some(true),
            });
    }
    runners
}

fn status_from_report(
    grant: &MemberGrant,
    authorization: Option<Option<&GrantReport>>,
) -> CredentialStatus {
    if grant.kind == MemberGrantKind::ProviderCredentialKindNative {
        return native_status(
            grant.state != MemberGrantState::CredentialStateRevoked,
            grant.generation,
            authorization,
        );
    }
    let (runner_state, next_action) = match (grant.state, authorization) {
        (MemberGrantState::CredentialStateRevoked, _) => {
            (RunnerCredentialState::NotDelivered, NextAction::None)
        }
        (MemberGrantState::CredentialStateNeedsAttention, _) => {
            (RunnerCredentialState::Refused, NextAction::Reconnect)
        }
        (MemberGrantState::CredentialStateActive, None) => (
            RunnerCredentialState::NotDelivered,
            NextAction::AuthorizeRunner,
        ),
        (MemberGrantState::CredentialStateActive, Some(_)) => {
            (RunnerCredentialState::Ready, NextAction::None)
        }
    };
    CredentialStatus {
        runner_state,
        next_action,
    }
}

/// What a grant is, as far as its next action's step names it: a grant of either kind by its
/// ID and provider.
pub(in crate::cli) fn grant_subject(grant: &MemberGrant) -> Subject<'_> {
    let provider = grant.provider.as_str();
    match grant.kind {
        MemberGrantKind::ProviderCredentialKindOAuth => Subject::OAuthGrant {
            id: &grant.id,
            provider,
        },
        MemberGrantKind::ProviderCredentialKindNative => Subject::AgentLogin {
            id: &grant.id,
            provider,
        },
    }
}

/// The status of a native grant's authorization in force, given its runner's report if any
/// (`authorization` is `Some(report)`), or of the grant when it has none (`None`).
fn native_status(
    active: bool,
    generation: i64,
    authorization: Option<Option<&GrantReport>>,
) -> CredentialStatus {
    let (runner_state, next_action) = match (active, authorization) {
        (false, _) => (RunnerCredentialState::NotDelivered, NextAction::None),
        (true, None) => (
            RunnerCredentialState::NotDelivered,
            NextAction::AuthorizeRunner,
        ),
        (true, Some(report)) => {
            match report {
                // Cloud holds what the runner has not reported installing.
                None => (RunnerCredentialState::Pending, NextAction::WaitForRunner),
                Some(report) => match report.state {
                    AgentLoginReportState::CredentialReportStateDelivered
                        if report.generation == Some(generation) =>
                    {
                        match report.last_use.map(|last_use| last_use.as_str()) {
                            None => (RunnerCredentialState::Unverified, NextAction::None),
                            Some("refused") => {
                                (RunnerCredentialState::Refused, NextAction::Reconnect)
                            }
                            Some("exhausted")
                                if report
                                    .resets_at
                                    .as_deref()
                                    .and_then(reset_time)
                                    .is_none_or(|reset| reset > useful_support::utc_now()) =>
                            {
                                (RunnerCredentialState::Exhausted, NextAction::WaitForReset)
                            }
                            // Past its reset, no use has confirmed the login yet.
                            Some("exhausted") => {
                                (RunnerCredentialState::Unverified, NextAction::None)
                            }
                            Some(_) => (RunnerCredentialState::Ready, NextAction::None),
                        }
                    }
                    AgentLoginReportState::CredentialReportStateDelivered
                    | AgentLoginReportState::CredentialReportStateNotAuthorized
                    | AgentLoginReportState::CredentialReportStateRevoked => {
                        (RunnerCredentialState::Pending, NextAction::WaitForRunner)
                    }
                    AgentLoginReportState::CredentialReportStateInstallFailed
                    | AgentLoginReportState::CredentialReportStateStaleGeneration
                    | AgentLoginReportState::CredentialReportStateCloudUnavailable => {
                        (RunnerCredentialState::NotDelivered, NextAction::SyncRunner)
                    }
                    AgentLoginReportState::CredentialReportStateUnsupportedTarget => {
                        (RunnerCredentialState::NotDelivered, NextAction::CheckTarget)
                    }
                    AgentLoginReportState::CredentialReportStateForeignLogin => (
                        RunnerCredentialState::NotDelivered,
                        NextAction::ResolveServiceLogin,
                    ),
                },
            }
        }
    };
    CredentialStatus {
        runner_state,
        next_action,
    }
}

fn removal_pending(sign_in: &RunnerSignIn) -> bool {
    sign_in
        .removal
        .as_deref()
        .is_some_and(|removal| removal.state.as_str() == "pending")
}

pub(super) fn listed_sign_in(sign_in: &RunnerSignIn) -> bool {
    sign_in.ended_at.is_none() || removal_pending(sign_in)
}

fn sign_in_status(sign_in: &RunnerSignIn) -> CredentialStatus {
    use NextAction as Action;
    use RunnerCredentialState as State;
    use RunnerSignInLastUse as Use;

    let (runner_state, next_action) = match sign_in.report.as_deref() {
        _ if sign_in.ended_at.is_some() => (
            State::NotDelivered,
            if removal_pending(sign_in) {
                Action::WaitForRunner
            } else {
                Action::None
            },
        ),
        None => (State::Pending, Action::WaitForRunner),
        Some(report) if report.state == RunnerSignInReportState::SignedOut => {
            (State::Refused, Action::Reconnect)
        }
        Some(report) => match report.last_use {
            Some(Use::Accepted) => (State::Ready, Action::None),
            Some(Use::Refused) => (State::Refused, Action::Reconnect),
            Some(Use::Exhausted)
                if report
                    .resets_at
                    .as_deref()
                    .and_then(reset_time)
                    .is_none_or(|reset| reset > useful_support::utc_now()) =>
            {
                (State::Exhausted, Action::WaitForReset)
            }
            None | Some(Use::Exhausted) => (State::Unverified, Action::None),
        },
    };
    CredentialStatus {
        runner_state,
        next_action,
    }
}

pub(in crate::cli) fn project_sign_in(sign_in: &RunnerSignIn) -> MemberStatus {
    MemberStatus::with_reset(
        sign_in_status(sign_in),
        Subject::RunnerSignIn {
            runner: &sign_in.runner_name,
        },
        sign_in
            .report
            .as_deref()
            .and_then(|report| report.resets_at.as_deref()),
    )
}

/// The status of a provider the member has nothing unrevoked for.
const NOT_CONNECTED: CredentialStatus = CredentialStatus {
    runner_state: RunnerCredentialState::NotDelivered,
    next_action: NextAction::Connect,
};

/// The providers a workflow can use a credential of, grant providers first: the baseline of
/// [`providers`], named whether or not the deployment serves them.
pub(in crate::cli) const PROVIDERS: [Provider<'static>; 5] = [
    Provider::Grant("github", None),
    Provider::Grant("gitlab.com", None),
    Provider::Grant("linear", None),
    Provider::CodingAgent("claude_code"),
    Provider::CodingAgent("codex"),
];

/// The providers a command names in turn, in the order it prints or signs in to them:
/// `github`, `gitlab.com` and `linear`, each other OAuth provider `served` names, in its
/// order, then `claude_code` and `codex`. The five of [`PROVIDERS`] are named whether or not
/// the deployment serves them, and `served` is empty for a deployment that predates its read.
pub(in crate::cli) fn providers(served: &[ServedGrantProvider]) -> Vec<Provider<'_>> {
    let (oauth, agents): (Vec<_>, Vec<_>) = PROVIDERS
        .into_iter()
        .partition(|provider| matches!(provider, Provider::Grant(..)));
    let others = served.iter().filter(|served| {
        served.kind == MemberGrantKind::ProviderCredentialKindOAuth
            && !PROVIDERS.iter().any(|provider| {
                provider.name() == served.name
                    && provider.organization_id() == served.organization_id.as_deref()
            })
    });
    oauth
        .into_iter()
        .chain(
            others.map(|served| Provider::Grant(&served.name, served.organization_id.as_deref())),
        )
        .chain(agents)
        .collect()
}

/// A provider by its wire name: one an OAuth grant is made for, or a coding agent.
#[derive(Clone, Copy)]
pub(in crate::cli) enum Provider<'a> {
    Grant(&'a str, Option<&'a str>),
    CodingAgent(&'a str),
}

impl<'a> Provider<'a> {
    /// The provider whose grant a kind a workflow calls for names; `gitlab` is
    /// GitLab.com.
    pub(in crate::cli) const fn of_kind(kind: CredentialKind) -> Self {
        match kind {
            CredentialKind::Github => Self::Grant("github", None),
            CredentialKind::Gitlab => Self::Grant("gitlab.com", None),
            CredentialKind::Linear => Self::Grant("linear", None),
            CredentialKind::ClaudeCode => Self::CodingAgent("claude_code"),
            CredentialKind::Codex => Self::CodingAgent("codex"),
        }
    }

    pub(in crate::cli) const fn name(self) -> &'a str {
        match self {
            Self::Grant(name, _) | Self::CodingAgent(name) => name,
        }
    }

    pub(in crate::cli) const fn organization_id(self) -> Option<&'a str> {
        match self {
            Self::Grant(_, organization_id) => organization_id,
            Self::CodingAgent(_) => None,
        }
    }

    pub(in crate::cli) fn has_grant(self, grant: &MemberGrant) -> bool {
        self.name() == grant.provider.as_str()
            && (matches!(self, Self::CodingAgent(_))
                || self.organization_id() == grant.organization_id.as_deref())
    }

    /// The status of this provider when the member has nothing unrevoked for it.
    pub(in crate::cli) fn not_connected(self, runner: Option<&str>) -> MemberStatus {
        self.not_connected_as(None, runner)
    }

    /// Where the organization was read, use its slug in the connect command.
    pub(in crate::cli) fn not_connected_with_organization(
        self,
        slug: Option<&str>,
    ) -> MemberStatus {
        self.not_connected_as(slug, None)
    }

    fn not_connected_as(self, slug: Option<&str>, runner: Option<&str>) -> MemberStatus {
        let subject = match self {
            Self::Grant(provider, organization_id) => Subject::Grant {
                provider,
                organization: slug.or(organization_id),
            },
            Self::CodingAgent(provider) => Subject::CodingAgent { provider, runner },
        };
        MemberStatus::new(NOT_CONNECTED, subject)
    }
}

/// What a credential is, as far as its next action's step names it.
#[derive(Clone, Copy)]
pub(in crate::cli) enum Subject<'a> {
    /// A provider grant, or a grant provider the member has none for, by its provider.
    Grant {
        provider: &'a str,
        organization: Option<&'a str>,
    },
    /// An OAuth grant of the member's, by its ID, which names it whatever else they hold of
    /// its provider, and its provider.
    OAuthGrant { id: &'a str, provider: &'a str },
    /// An agent login, a native grant, by its ID and its coding agent.
    AgentLogin { id: &'a str, provider: &'a str },
    /// A coding agent the member has no agent login for.
    CodingAgent {
        provider: &'a str,
        runner: Option<&'a str>,
    },
    /// Claude Code on this runner.
    RunnerSignIn { runner: &'a str },
}

/// A grant provider's name on the wire: any provider id `GrantApi` admits.
pub(in crate::cli) fn grant_provider(grant: &Grant) -> &str {
    &grant.provider
}

/// A credential's status with the command or step its next action names, which only the text
/// form prints.
#[derive(Serialize)]
pub(in crate::cli) struct MemberStatus {
    #[serde(flatten)]
    status: CredentialStatus,
    #[serde(skip)]
    step: Option<String>,
}

impl MemberStatus {
    pub(in crate::cli) fn new(status: CredentialStatus, subject: Subject<'_>) -> Self {
        Self::with_reset(status, subject, None)
    }

    pub(in crate::cli) fn with_reset(
        status: CredentialStatus,
        subject: Subject<'_>,
        resets_at: Option<&str>,
    ) -> Self {
        Self {
            status,
            step: member_step(status.next_action, subject, resets_at),
        }
    }

    /// The runner state and the next action, a line each.
    pub(in crate::cli) fn write_human(
        &self,
        output: &mut impl Write,
        indent: &str,
    ) -> io::Result<()> {
        writeln!(
            output,
            "{indent}runner state: {}",
            self.status.runner_state.as_str()
        )?;
        writeln!(output, "{indent}next action: {}", self.next_action_text())
    }

    /// The next action as the text form prints it: the action, then the command or step it
    /// names when it names one.
    pub(in crate::cli) fn next_action_text(&self) -> String {
        let next_action = self.status.next_action.as_str();
        match &self.step {
            Some(step) => format!("{next_action}: {step}"),
            None => next_action.to_owned(),
        }
    }
}

/// The command or step a member's next action names. Waiting for a runner names none.
fn member_step(
    next_action: NextAction,
    subject: Subject<'_>,
    resets_at: Option<&str>,
) -> Option<String> {
    match (next_action, subject) {
        (NextAction::WaitForReset, _) => resets_at
            .filter(|value| reset_time(value).is_some())
            .map(|value| format!("wait until {value}")),
        (NextAction::Reconnect, Subject::AgentLogin { provider, .. }) => Some(format!(
            "sign in again with `useful account credential reconnect {provider}`"
        )),
        (NextAction::Reconnect, Subject::RunnerSignIn { runner }) => Some(format!(
            "sign in again with `useful account credential reconnect claude_code --runner {runner}`"
        )),
        (
            NextAction::Reconnect,
            Subject::Grant { provider, .. } | Subject::OAuthGrant { provider, .. },
        ) => Some(naming_the_app(
            provider,
            format!("consent again with `useful account credential reconnect {provider}`"),
        )),
        (
            NextAction::Connect,
            Subject::Grant {
                provider,
                organization,
            },
        ) => {
            let mut command = format!("useful account credential connect {provider}");
            if let Some(organization) = organization {
                command.push_str(&format!(" --org {organization}"));
            }
            Some(naming_the_app(provider, format!("consent with `{command}`")))
        }
        (NextAction::Connect, Subject::CodingAgent { provider: "claude_code", runner }) => {
            let runner = runner.unwrap_or("RUNNER");
            Some(format!("sign in on a runner with `useful account credential connect claude_code --runner {runner}`"))
        }
        (NextAction::Connect, Subject::CodingAgent { provider, .. }) => {
            Some(format!("sign in with `useful account credential connect {provider}`"))
        }
        (
            NextAction::AuthorizeRunner,
            Subject::AgentLogin { id, .. } | Subject::OAuthGrant { id, .. },
        ) => Some(format!(
            "authorize a runner with `useful account credential authorize {id} --runner RUNNER --yes`"
        )),
        (NextAction::SyncRunner, _) => Some(
            "on the runner's host, set credentials up again with `useful runner sync`"
                .to_owned(),
        ),
        (NextAction::CheckTarget, _) => Some(
            "the deployment does not serve this coding agent for the runner's operating system"
                .to_owned(),
        ),
        (NextAction::ResolveRunnerConflict, _) => Some(
            "the runner holds another login for this coding agent. Its owner can end that authorization with `useful account credential deauthorize CREDENTIAL --runner RUNNER --yes`".to_owned(),
        ),
        (NextAction::ResolveServiceLogin, _) => Some(
            "the runner leaves this coding agent to its service's own login and does not install the credential. Credential mode `host` always skips installation. An owner of the runner's organization changes the mode with `useful runner credentials`"
                .to_owned(),
        ),
        _ => None,
    }
}

fn reset_time(value: &str) -> Option<OffsetDateTime> {
    OffsetDateTime::parse(value, &Rfc3339).ok()
}

/// `step`, the member's own sign-in to `provider`, and for `github` the other choice, acting as
/// the GitHub App, which an owner of the organization takes.
fn naming_the_app(provider: &str, step: String) -> String {
    match super::github_app_alternative(provider) {
        Some(command) => format!("{step}, or have an owner act as the GitHub App with `{command}`"),
        None => step,
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};
    use useful_api::MemberGrant;
    use useful_support::NextAction;

    use super::grant_authorization_status;

    fn status(runner_state: &str, next_action: NextAction) -> Value {
        json!({"runnerState": runner_state, "nextAction": next_action})
    }

    // A native grant at generation 3 whose one authorization in force carries `report`.
    fn native(state: &str, report: Option<serde_json::Value>) -> MemberGrant {
        let mut authorization = serde_json::json!({
            "id": "aga_01k0z6r1w8f4jy2m7q9v3x5abc",
            "runnerId": "rnr_01k0z6r1w8f4jy2m7q9v3x5abc",
            "organizationId": "org_01k0z6r1w8f4jy2m7q9v3x5abc",
            "createdAt": "2026-11-01T09:05:00Z"
        });
        if let Some(report) = report {
            authorization["report"] = report;
        }
        serde_json::from_value(serde_json::json!({
            "id": "agl_01k0z6r1w8f4jy2m7q9v3x5abc",
            "kind": "native",
            "provider": "codex",
            "state": state,
            "owner": "member",
            "custody": "stored",
            "audience": "all_runs",
            "generation": 3,
            "createdAt": "2026-11-01T09:00:00Z",
            "authorizations": [authorization]
        }))
        .unwrap()
    }

    fn report(state: &str, generation: Option<i64>, last_use: Option<&str>) -> serde_json::Value {
        let mut report = serde_json::json!({
            "state": state,
            "reportedAt": "2026-11-02T10:02:00Z"
        });
        if let Some(generation) = generation {
            report["generation"] = generation.into();
        }
        if let Some(last_use) = last_use {
            report["lastUse"] = last_use.into();
        }
        report
    }

    #[test]
    fn exhausted_native_authorization_waits_for_reset() {
        const AHEAD: &str = "2099-12-01T12:00:00Z";
        const PASSED: &str = "2000-12-01T12:00:00Z";
        for (state, reset, expected) in [
            (
                "needs_attention",
                Some(AHEAD),
                status("exhausted", NextAction::WaitForReset),
            ),
            (
                "needs_attention",
                None,
                status("exhausted", NextAction::WaitForReset),
            ),
            // No use has confirmed the login since its limit reset.
            (
                "active",
                Some(PASSED),
                status("unverified", NextAction::None),
            ),
        ] {
            let mut exhausted = report("delivered", Some(3), Some("exhausted"));
            if let Some(reset) = reset {
                exhausted["resetsAt"] = reset.into();
            }
            let grant = native(state, Some(exhausted));
            assert_eq!(
                serde_json::to_value(grant_authorization_status(
                    &grant,
                    grant.authorizations.first()
                ))
                .unwrap(),
                expected
            );
        }
    }

    #[test]
    fn runner_sign_in_status_tracks_the_current_report_and_removal() {
        use NextAction::{None as NoAction, Reconnect, WaitForReset, WaitForRunner};
        use useful_api::{
            RunnerSignIn, RunnerSignInLastUse as Use, RunnerSignInReport,
            RunnerSignInReportState as State,
        };

        let mut sign_in = RunnerSignIn::default();
        assert_eq!(
            serde_json::to_value(super::sign_in_status(&sign_in)).unwrap(),
            status("pending", WaitForRunner)
        );

        for (report_state, last_use, reset, runner_state, action) in [
            (State::SignedIn, None, None, "unverified", NoAction),
            (
                State::SignedIn,
                Some(Use::Accepted),
                None,
                "ready",
                NoAction,
            ),
            (
                State::SignedOut,
                Some(Use::Accepted),
                None,
                "refused",
                Reconnect,
            ),
            (
                State::SignedIn,
                Some(Use::Refused),
                None,
                "refused",
                Reconnect,
            ),
            (
                State::SignedIn,
                Some(Use::Exhausted),
                None,
                "exhausted",
                WaitForReset,
            ),
            (
                State::SignedIn,
                Some(Use::Exhausted),
                Some("2099-12-01T12:00:00Z"),
                "exhausted",
                WaitForReset,
            ),
            (
                State::SignedIn,
                Some(Use::Exhausted),
                Some("2000-12-01T12:00:00Z"),
                "unverified",
                NoAction,
            ),
        ] {
            let mut report =
                RunnerSignInReport::new(report_state, "2026-11-02T10:02:00Z".to_owned());
            report.last_use = last_use;
            report.resets_at = reset.map(str::to_owned);
            sign_in.report = Some(Box::new(report));
            assert_eq!(
                serde_json::to_value(super::sign_in_status(&sign_in)).unwrap(),
                status(runner_state, action)
            );
        }

        sign_in.ended_at = Some("2026-11-02T10:03:00Z".to_owned());
        for (removal, action) in [("pending", WaitForRunner), ("confirmed", NoAction)] {
            sign_in.removal = Some(serde_json::from_value(json!({"state": removal})).unwrap());
            assert_eq!(
                serde_json::to_value(super::sign_in_status(&sign_in)).unwrap(),
                status("not_delivered", action)
            );
        }
    }

    #[test]
    fn native_pool_runners_map_their_report_or_conflict() {
        let mut grant = native("active", None);
        let pool = serde_json::json!({
            "id": "aga_01k0z6r1w8f4jy2m7q9v3x5abc",
            "runnerPoolId": "rpl_01k0z6r1w8f4jy2m7q9v3x5abc",
            "organizationId": "org_01k0z6r1w8f4jy2m7q9v3x5abc",
            "createdAt": "2026-11-01T09:05:00Z",
            "runners": [
                {"runnerId": "ready", "conflict": false, "report": report("delivered", Some(3), Some("accepted"))},
                {"runnerId": "conflict", "conflict": true}
            ]
        });
        grant.authorizations = vec![serde_json::from_value(pool).unwrap()];
        let runners = super::grant_runners(&grant);
        assert_eq!(
            serde_json::to_value(runners["ready"].status(&grant)).unwrap(),
            status("ready", NextAction::None)
        );
        assert_eq!(
            serde_json::to_value(runners["conflict"].status(&grant)).unwrap(),
            status("not_delivered", NextAction::ResolveRunnerConflict)
        );
    }

    // The owner's view of a native grant's authorization and of the grant.
    #[test]
    fn an_authorization_maps_cloud_facts_to_the_owners_column() {
        use NextAction::{
            AuthorizeRunner, CheckTarget, Reconnect, ResolveServiceLogin, SyncRunner, WaitForRunner,
        };
        let cases = [
            (None, status("pending", WaitForRunner)),
            (
                Some(report("delivered", Some(2), Some("accepted"))),
                status("pending", WaitForRunner),
            ),
            (
                Some(report("delivered", None, None)),
                status("pending", WaitForRunner),
            ),
            (
                Some(report("not_authorized", None, None)),
                status("pending", WaitForRunner),
            ),
            (
                Some(report("revoked", None, None)),
                status("pending", WaitForRunner),
            ),
            (
                Some(report("delivered", Some(3), Some("accepted"))),
                status("ready", NextAction::None),
            ),
            (
                Some(report("delivered", Some(3), None)),
                status("unverified", NextAction::None),
            ),
            (
                Some(report("delivered", Some(3), Some("refused"))),
                status("refused", Reconnect),
            ),
            (
                Some(report("install_failed", Some(2), None)),
                status("not_delivered", SyncRunner),
            ),
            (
                Some(report("stale_generation", Some(2), None)),
                status("not_delivered", SyncRunner),
            ),
            (
                Some(report("cloud_unavailable", None, None)),
                status("not_delivered", SyncRunner),
            ),
            (
                Some(report("unsupported_target", None, None)),
                status("not_delivered", CheckTarget),
            ),
            (
                Some(report("foreign_login", None, None)),
                status("not_delivered", ResolveServiceLogin),
            ),
        ];
        for (report, expected) in cases {
            let grant = native("active", report.clone());
            assert_eq!(
                serde_json::to_value(grant_authorization_status(
                    &grant,
                    grant.authorizations.first()
                ))
                .unwrap(),
                expected,
                "{report:?}"
            );
        }

        let active = native("active", None);
        assert_eq!(
            serde_json::to_value(grant_authorization_status(&active, None)).unwrap(),
            status("not_delivered", AuthorizeRunner)
        );
        let revoked = native("revoked", None);
        assert_eq!(
            serde_json::to_value(grant_authorization_status(&revoked, None)).unwrap(),
            status("not_delivered", NextAction::None)
        );
    }

    #[test]
    fn a_grants_authorization_maps_its_kind_and_state_to_the_owners_column() {
        let authorization = serde_json::json!({
            "id": "pga_01k0z6r1w8f4jy2m7q9v3x5abc",
            "runnerId": "rnr_01k0z6r1w8f4jy2m7q9v3x5abc",
            "organizationId": "org_01k0z6r1w8f4jy2m7q9v3x5abc",
            "createdAt": "2026-11-01T09:05:00Z",
            "report": {"state": "delivered", "generation": 1, "reportedAt": "2026-11-01T09:06:00Z"}
        });
        let grant = |kind: &str, state: &str| -> MemberGrant {
            serde_json::from_value(serde_json::json!({
                "id": "pgr_01k0z6r1w8f4jy2m7q9v3x5abc",
                "kind": kind,
                "provider": if kind == "oauth" { "github" } else { "codex" },
                "state": state,
                "owner": "member",
                "custody": if kind == "oauth" { "brokered" } else { "stored" },
                "audience": if kind == "oauth" { "owner_runs" } else { "all_runs" },
                "reason": (state == "needs_attention").then_some("refused"),
                "generation": 1,
                "createdAt": "2026-11-01T09:00:00Z",
                "authorizations": [authorization.clone()]
            }))
            .unwrap()
        };
        use NextAction::{AuthorizeRunner, Reconnect};
        for (kind, state, authorized, expected) in [
            ("oauth", "active", true, status("ready", NextAction::None)),
            (
                "oauth",
                "active",
                false,
                status("not_delivered", AuthorizeRunner),
            ),
            (
                "oauth",
                "needs_attention",
                true,
                status("refused", Reconnect),
            ),
            (
                "oauth",
                "needs_attention",
                false,
                status("refused", Reconnect),
            ),
            (
                "oauth",
                "revoked",
                false,
                status("not_delivered", NextAction::None),
            ),
            // A native grant reads its runner's report, as an agent login does.
            (
                "native",
                "active",
                true,
                status("unverified", NextAction::None),
            ),
            (
                "native",
                "active",
                false,
                status("not_delivered", AuthorizeRunner),
            ),
            (
                "native",
                "revoked",
                false,
                status("not_delivered", NextAction::None),
            ),
        ] {
            let grant = grant(kind, state);
            let authorization = grant.authorizations.first().filter(|_| authorized);
            assert_eq!(
                serde_json::to_value(grant_authorization_status(&grant, authorization)).unwrap(),
                expected,
                "{kind} {state} {authorized}"
            );
        }
    }
}
