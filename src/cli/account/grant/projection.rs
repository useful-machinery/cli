//! Runner state and next actions for credentials as the member reads them.

use std::io::{self, Write};

use serde::Serialize;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

use useful_api::{
    AgentLoginReportState, Grant, GrantReport, MemberGrant, MemberGrantKind, MemberGrantState,
    RunnerSignIn, RunnerSignInLastUse, RunnerSignInReportState, ServedGrantProvider,
};
use useful_runner::CredentialKind;
use useful_support::{CredentialStatus, NextAction, RunnerCredentialState};

/// The delivery and report on a native credential's bound runner.
pub(in crate::cli) struct GrantRunner<'a> {
    pub(in crate::cli) delivery: Option<(i64, &'a str)>,
    pub(in crate::cli) report: Option<&'a GrantReport>,
}

impl<'a> GrantRunner<'a> {
    pub(super) fn resets_at(&self) -> Option<&'a str> {
        self.report.and_then(|report| report.resets_at.as_deref())
    }
}

/// Read the exchange with the runner holding a native credential's binding.
pub(in crate::cli) fn grant_binding(grant: &MemberGrant) -> Option<GrantRunner<'_>> {
    if grant.kind != MemberGrantKind::ProviderCredentialKindNative {
        return None;
    }
    grant.runner_id.as_ref()?;
    Some(GrantRunner {
        delivery: grant
            .delivery
            .as_ref()
            .map(|delivery| (delivery.generation, delivery.delivered_at.as_str())),
        report: grant.report.as_deref(),
    })
}

pub(in crate::cli) fn grant_status(
    grant: &MemberGrant,
    binding: Option<&GrantRunner<'_>>,
) -> CredentialStatus {
    let (runner_state, next_action) = match (grant.state, grant.kind) {
        (MemberGrantState::CredentialStateRevoked, _) => {
            (RunnerCredentialState::NotDelivered, NextAction::None)
        }
        (
            MemberGrantState::CredentialStateNeedsAttention,
            MemberGrantKind::ProviderCredentialKindOAuth,
        ) => (RunnerCredentialState::Refused, NextAction::Reconnect),
        (MemberGrantState::CredentialStateActive, MemberGrantKind::ProviderCredentialKindOAuth) => {
            (RunnerCredentialState::Ready, NextAction::None)
        }
        (_, MemberGrantKind::ProviderCredentialKindNative) => {
            if grant.provider == "codex" && grant.runner_id.is_none() {
                (RunnerCredentialState::NotDelivered, NextAction::Disconnect)
            } else {
                return native_status(grant.generation, binding.and_then(|binding| binding.report));
            }
        }
    };
    CredentialStatus {
        runner_state,
        next_action,
    }
}

/// What a grant is, as far as its next action's step names it: a grant of either kind by its
/// ID and provider.
fn grant_subject(grant: &MemberGrant) -> Subject<'_> {
    let provider = grant.provider.as_str();
    match grant.kind {
        MemberGrantKind::ProviderCredentialKindOAuth => Subject::Grant {
            provider,
            organization: grant.organization_id.as_deref(),
        },
        MemberGrantKind::ProviderCredentialKindNative => Subject::AgentLogin { id: &grant.id },
    }
}

/// The status of a native credential given the report from its binding.
fn native_status(generation: i64, report: Option<&GrantReport>) -> CredentialStatus {
    let (runner_state, next_action) = match report {
        None => (RunnerCredentialState::Pending, NextAction::WaitForRunner),
        Some(report) => match report.state {
            AgentLoginReportState::CredentialReportStateDelivered
                if report.generation == Some(generation) =>
            {
                match report.last_use.map(|last_use| last_use.as_str()) {
                    None => (RunnerCredentialState::Unverified, NextAction::None),
                    Some("refused") => (RunnerCredentialState::Refused, NextAction::Reconnect),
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
                    Some("exhausted") => (RunnerCredentialState::Unverified, NextAction::None),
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
    /// An agent login, a native grant, by its ID.
    AgentLogin { id: &'a str },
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

    pub(in crate::cli) fn for_grant(
        grant: &MemberGrant,
        binding: Option<&GrantRunner<'_>>,
    ) -> Self {
        Self::with_reset(
            grant_status(grant, binding),
            grant_subject(grant),
            binding.and_then(GrantRunner::resets_at),
        )
    }

    pub(in crate::cli) const fn runner_state(&self) -> RunnerCredentialState {
        self.status.runner_state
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
        (NextAction::Reconnect, Subject::AgentLogin { id, .. }) => Some(format!(
            "sign in again with `useful account credential reconnect {id}`"
        )),
        (NextAction::Reconnect, Subject::RunnerSignIn { runner }) => Some(format!(
            "sign in again with `useful account credential reconnect claude_code --runner {runner}`"
        )),
        (
            NextAction::Reconnect,
            Subject::Grant { provider, .. },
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
        (NextAction::Connect, Subject::CodingAgent { provider, runner }) => {
            let runner = runner.unwrap_or("RUNNER");
            Some(format!("sign in on a runner with `useful account credential connect {provider} --runner {runner}`"))
        }
        (NextAction::Disconnect, Subject::AgentLogin { id, .. }) => Some(format!(
            "remove the login with `useful account credential disconnect {id} --yes`"
        )),
        (NextAction::SyncRunner, _) => Some(
            "on the runner's host, set credentials up again with `useful runner sync`"
                .to_owned(),
        ),
        (NextAction::CheckTarget, _) => Some(
            "the deployment does not serve this coding agent for the runner's operating system"
                .to_owned(),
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

/// The member's own sign-in step and, for GitHub, the organization owner's command to
/// enable the GitHub App for member runs.
fn naming_the_app(provider: &str, step: String) -> String {
    match super::github_app_alternative(provider) {
        Some(command) => format!(
            "{step}, or ask an organization owner to enable the GitHub App for member runs with `{command}`"
        ),
        None => step,
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};
    use useful_api::MemberGrant;
    use useful_support::NextAction;

    use super::{grant_binding, grant_status};

    fn status(runner_state: &str, next_action: NextAction) -> Value {
        json!({"runnerState": runner_state, "nextAction": next_action})
    }

    // A native grant at generation 3 with an optional report from its bound runner.
    fn native(state: &str, report: Option<serde_json::Value>) -> MemberGrant {
        serde_json::from_value(serde_json::json!({
            "id": "agl_01k0z6r1w8f4jy2m7q9v3x5abc",
            "kind": "native",
            "provider": "codex",
            "state": state,
            "owner": "member",
            "custody": "stored",
            "audience": "all_runs",
            "runnerId": "rnr_01k0z6r1w8f4jy2m7q9v3x5abc",
            "generation": 3,
            "createdAt": "2026-11-01T09:00:00Z",
            "report": report,
            "removals": []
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
    fn exhausted_native_binding_waits_for_reset() {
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
                serde_json::to_value(grant_status(&grant, grant_binding(&grant).as_ref())).unwrap(),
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

    // The owner's view of a native grant and its runner.
    #[test]
    fn a_binding_maps_cloud_facts_to_the_owners_column() {
        use NextAction::{
            CheckTarget, Disconnect, Reconnect, ResolveServiceLogin, SyncRunner, WaitForRunner,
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
                serde_json::to_value(grant_status(&grant, grant_binding(&grant).as_ref())).unwrap(),
                expected,
                "{report:?}"
            );
        }

        let mut active = native("active", None);
        active.runner_id = None;
        assert_eq!(
            serde_json::to_value(grant_status(&active, None)).unwrap(),
            status("not_delivered", Disconnect)
        );
        let revoked = native("revoked", None);
        assert_eq!(
            serde_json::to_value(grant_status(&revoked, None)).unwrap(),
            status("not_delivered", NextAction::None)
        );
    }

    #[test]
    fn a_grants_kind_state_and_binding_determine_its_status() {
        let report = serde_json::json!({
            "state": "delivered",
            "generation": 1,
            "reportedAt": "2026-11-01T09:06:00Z"
        });
        let grant = |kind: &str, state: &str, bound: bool| -> MemberGrant {
            serde_json::from_value(serde_json::json!({
                "id": "pgr_01k0z6r1w8f4jy2m7q9v3x5abc",
                "kind": kind,
                "provider": if kind == "oauth" { "github" } else { "codex" },
                "state": state,
                "owner": "member",
                "custody": if kind == "oauth" { "brokered" } else { "stored" },
                "audience": if kind == "oauth" { "owner_runs" } else { "all_runs" },
                "runnerId": (kind == "native" && bound).then_some("rnr_01k0z6r1w8f4jy2m7q9v3x5abc"),
                "reason": (state == "needs_attention").then_some("refused"),
                "generation": 1,
                "createdAt": "2026-11-01T09:00:00Z",
                "report": (kind == "native" && bound).then_some(&report)
            }))
            .unwrap()
        };
        use NextAction::Reconnect;
        for (kind, state, bound, expected) in [
            ("oauth", "active", false, status("ready", NextAction::None)),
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
                status("not_delivered", NextAction::Disconnect),
            ),
            (
                "native",
                "revoked",
                false,
                status("not_delivered", NextAction::None),
            ),
        ] {
            let grant = grant(kind, state, bound);
            assert_eq!(
                serde_json::to_value(grant_status(&grant, grant_binding(&grant).as_ref())).unwrap(),
                expected,
                "{kind} {state} {bound}"
            );
        }
    }
}
