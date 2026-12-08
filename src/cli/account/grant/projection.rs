//! Runner state and next actions for credentials as the member reads them.

use std::io::{self, Write};

use serde::Serialize;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

use useful_api::{
    Grant, MemberGrant, MemberGrantKind, MemberGrantState, RunnerSignIn, RunnerSignInLastUse,
    RunnerSignInProvider, RunnerSignInReportState, ServedGrantProvider,
};
use useful_runner::CredentialKind;
use useful_support::{CredentialStatus, NextAction, RunnerCredentialState};

fn grant_status(grant: &MemberGrant) -> CredentialStatus {
    let (runner_state, next_action) = match grant.state {
        MemberGrantState::CredentialStateRevoked => {
            (RunnerCredentialState::NotDelivered, NextAction::None)
        }
        MemberGrantState::CredentialStateNeedsAttention => {
            (RunnerCredentialState::Refused, NextAction::Reconnect)
        }
        MemberGrantState::CredentialStateActive => (RunnerCredentialState::Ready, NextAction::None),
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
            agent: sign_in.provider,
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
    Provider::CodingAgent(RunnerSignInProvider::ClaudeCode),
    Provider::CodingAgent(RunnerSignInProvider::Codex),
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
    CodingAgent(RunnerSignInProvider),
}

impl<'a> Provider<'a> {
    /// The provider whose grant a kind a workflow calls for names; `gitlab` is
    /// GitLab.com.
    pub(in crate::cli) fn of_kind(kind: &'a CredentialKind) -> Self {
        match kind {
            CredentialKind::Github => Self::Grant("github", None),
            CredentialKind::Gitlab => Self::Grant("gitlab.com", None),
            CredentialKind::Linear => Self::Grant("linear", None),
            CredentialKind::ClaudeCode => Self::CodingAgent(RunnerSignInProvider::ClaudeCode),
            CredentialKind::Codex => Self::CodingAgent(RunnerSignInProvider::Codex),
            CredentialKind::Provider(provider) => Self::Grant(provider.as_str(), None),
        }
    }

    pub(in crate::cli) const fn name(self) -> &'a str {
        match self {
            Self::Grant(name, _) => name,
            Self::CodingAgent(RunnerSignInProvider::ClaudeCode) => super::CLAUDE_CODE,
            Self::CodingAgent(RunnerSignInProvider::Codex) => super::CODEX,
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
            Self::CodingAgent(_) => Subject::CodingAgent {
                provider: self.name(),
                runner,
            },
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
    /// A coding agent the member has no agent login for.
    CodingAgent {
        provider: &'a str,
        runner: Option<&'a str>,
    },
    /// A coding agent signed in on this runner.
    RunnerSignIn {
        agent: RunnerSignInProvider,
        runner: &'a str,
    },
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

    pub(in crate::cli) fn for_grant(grant: &MemberGrant) -> Self {
        Self::new(
            grant_status(grant),
            Subject::Grant {
                provider: &grant.provider,
                organization: grant.organization_id.as_deref(),
            },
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
        (NextAction::Reconnect, Subject::RunnerSignIn { agent, runner }) => Some(format!(
            "sign in again with `useful account credential reconnect {agent} --runner {runner}`"
        )),
        (NextAction::Reconnect, Subject::Grant { provider, .. }) => Some(naming_the_app(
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
            Some(naming_the_app(
                provider,
                format!("consent with `{command}`"),
            ))
        }
        (NextAction::Connect, Subject::CodingAgent { provider, runner }) => {
            let runner = runner.unwrap_or("RUNNER");
            Some(format!(
                "sign in on a runner with `useful account credential connect {provider} --runner {runner}`"
            ))
        }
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

    use super::grant_status;

    fn status(runner_state: &str, next_action: NextAction) -> Value {
        json!({"runnerState": runner_state, "nextAction": next_action})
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
    fn oauth_grant_state_determines_its_status() {
        for (state, expected) in [
            ("active", status("ready", NextAction::None)),
            ("needs_attention", status("refused", NextAction::Reconnect)),
            ("revoked", status("not_delivered", NextAction::None)),
        ] {
            let grant: MemberGrant = serde_json::from_value(json!({
                "id": "pgr_01k0z6r1w8f4jy2m7q9v3x5abc",
                "kind": "oauth",
                "provider": "github",
                "state": state,
                "owner": "member",
                "custody": "brokered",
                "audience": "owner_runs",
                "generation": 1,
                "createdAt": "2026-11-01T09:00:00Z",
            }))
            .unwrap();
            assert_eq!(
                serde_json::to_value(grant_status(&grant)).unwrap(),
                expected,
                "{state}"
            );
        }
    }
}
