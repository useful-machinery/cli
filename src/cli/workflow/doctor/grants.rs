//! The grants read of `useful workflow doctor`: the signed-in member's own unrevoked grants,
//! each requirement shown beside what the member holds of its provider, with the runner state
//! and next action of the member's projection on each runner a grant is authorized for, or on
//! the one `--runner` names. It lives in the command because `useful-runner` reaches neither the
//! API nor the human session. Without `--runner` it changes no requirement's state or code; with
//! it, it says whether that runner's host or a grant meets a requirement, and why no grant does.

use std::io::{self, Write};

use serde::Serialize;

use useful_api::{MemberGrant, MemberGrantKind};
use useful_runner::CredentialKind;
use useful_support::{NextAction, RunnerCredentialState};

use super::super::super::account::grant;
use super::super::super::account::grant::projection::{
    Access, MemberStatus, Provider, grant_authorization_status, grant_runners, grant_subject,
};
use crate::cli::context::Organization;

/// The member's unrevoked grants, as read for one invocation, and the runner `--runner` named.
pub(super) struct Held<'a> {
    grants: Vec<MemberGrant>,
    github_organization: Option<Organization>,
    runner: Option<&'a str>,
}

/// What the runner `--runner` names makes of a requirement.
pub(super) enum OnRunner {
    /// The runner's host supplies the coding agent itself.
    Host,
    /// A grant of the member's is usable there.
    Grant,
    /// No grant is usable there, for the reason given.
    Shortfall(Shortfall),
}

impl<'a> Held<'a> {
    pub(super) fn new(read: grant::DoctorGrants, runner: Option<&'a str>) -> Self {
        Self {
            grants: read.grants,
            github_organization: read.github_organization,
            runner,
        }
    }

    /// The runner `--runner` named, by ID.
    pub(super) const fn runner(&self) -> Option<&'a str> {
        self.runner
    }

    pub(super) const fn uses_organization_github(&self) -> bool {
        self.github_organization.is_some()
    }
}

impl Held<'_> {
    /// The member's grants of `provider`.
    fn of_provider(&self, provider: Provider<'static>) -> impl Iterator<Item = &MemberGrant> {
        let row = self.github_organization.as_ref().map(|org| org.id.as_str());
        self.grants.iter().filter(move |grant| {
            if provider.name() == "github" {
                Provider::Grant("github", row).has_grant(grant)
            } else {
                grant.provider.as_str() == provider.name()
            }
        })
    }

    fn not_connected(&self, provider: Provider<'_>) -> MemberStatus {
        if provider.name() == "github"
            && let Some(organization) = &self.github_organization
        {
            return provider.not_connected_with_organization(Some(
                organization.slug.as_deref().unwrap_or(&organization.id),
            ));
        }
        provider.not_connected()
    }

    /// What the member holds of the provider `kind` names.
    pub(super) fn of(&self, kind: CredentialKind) -> ProviderView<'_> {
        let provider = Provider::of_kind(kind);
        let credentials: Vec<_> = self
            .of_provider(provider)
            .map(|grant| GrantView::new(grant, self.runner))
            .collect();
        ProviderView {
            provider: provider.name(),
            status: credentials.is_empty().then(|| self.not_connected(provider)),
            credentials,
        }
    }

    /// What the runner `--runner` names makes of the requirement of `kind`, or `None` when no
    /// runner is named. A coding agent the runner's host supplies itself, as `useful account
    /// credential connect --workflow --runner` reads it, is the host's; this is tested first,
    /// since a host's own login projects as `not_delivered`. Otherwise a grant is usable there
    /// when its runner state is `ready`, `unverified` or `pending`: a runner sets a login up
    /// for each assignment it admits before offering anything. Of several grants the one nearest
    /// to usable is reported, one authorized for the runner before one that is not.
    pub(super) fn on_runner(&self, kind: CredentialKind) -> Option<OnRunner> {
        let runner = self.runner?;
        if matches!(kind, CredentialKind::ClaudeCode | CredentialKind::Codex)
            && grant::host_supplies(&self.grants, kind, runner)
        {
            return Some(OnRunner::Host);
        }
        let provider = Provider::of_kind(kind);
        let nearest = self
            .of_provider(provider)
            .map(|grant| {
                let runners = grant_runners(grant);
                let authorized = runners.get(runner);
                let status = authorized.map_or_else(
                    || grant_authorization_status(grant, None),
                    |entry| entry.status(grant),
                );
                (
                    grant,
                    authorized.is_some(),
                    status,
                    authorized.and_then(|entry| entry.resets_at()),
                )
            })
            .min_by_key(|(_, authorized, status, _)| (!usable(status.runner_state), !authorized));
        let Some((grant, _, status, resets_at)) = nearest else {
            return Some(OnRunner::Shortfall(Shortfall::new(
                "credential_not_connected",
                Failing::Missing,
                &self.not_connected(provider),
            )));
        };
        let (code, failing) = match status.runner_state {
            RunnerCredentialState::Ready
            | RunnerCredentialState::Unverified
            | RunnerCredentialState::Pending => {
                return Some(OnRunner::Grant);
            }
            RunnerCredentialState::Refused | RunnerCredentialState::Exhausted => {
                ("credential_needs_attention", Failing::NeedsAttention)
            }
            RunnerCredentialState::NotDelivered => {
                let code = match status.next_action {
                    NextAction::None | NextAction::AuthorizeRunner | NextAction::Connect => {
                        "credential_not_authorized"
                    }
                    _ => "credential_not_ready",
                };
                (code, Failing::Missing)
            }
        };
        Some(OnRunner::Shortfall(Shortfall::new(
            code,
            failing,
            &MemberStatus::with_reset(status, grant_subject(grant), resets_at),
        )))
    }
}

/// Whether a grant is usable by a run's step on the runner.
const fn usable(runner_state: RunnerCredentialState) -> bool {
    matches!(
        runner_state,
        RunnerCredentialState::Ready
            | RunnerCredentialState::Unverified
            | RunnerCredentialState::Pending
    )
}

/// The failing state a grant gives a requirement.
#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum Failing {
    Missing,
    NeedsAttention,
}

impl Failing {
    pub(super) const fn as_str(self) -> &'static str {
        match self {
            Self::Missing => "missing",
            Self::NeedsAttention => "needs_attention",
        }
    }
}

/// A requirement no grant meets on the runner `--runner` names: its state, its code and the next
/// action of the grant status that fails it, with the command it names.
pub(super) struct Shortfall {
    pub(super) code: &'static str,
    pub(super) state: Failing,
    pub(super) next_action: String,
}

impl Shortfall {
    fn new(code: &'static str, state: Failing, status: &MemberStatus) -> Self {
        Self {
            code,
            state,
            next_action: status.next_action_text(),
        }
    }
}

/// What the member holds of one provider: each unrevoked grant, or, holding none, the status
/// that names how to make one.
#[derive(Serialize)]
pub(super) struct ProviderView<'a> {
    provider: &'static str,
    credentials: Vec<GrantView<'a>>,
    #[serde(flatten)]
    status: Option<MemberStatus>,
}

/// A grant as the doctor shows it: the fields of `useful account credential list`'s view that say
/// which grant it is and whose account, and its status on each runner reported.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct GrantView<'a> {
    id: &'a str,
    state: &'static str,
    generation: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    organization_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    identity_id: Option<&'a str>,
    authorizations: Vec<RunnerView<'a>>,
    // The grant's own runner state and next action when no authorization is reported.
    #[serde(flatten)]
    status: Option<MemberStatus>,
}

/// A grant's status on one runner it is authorized for.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RunnerView<'a> {
    runner_id: &'a str,
    access: Access,
    #[serde(flatten)]
    status: MemberStatus,
}

impl<'a> GrantView<'a> {
    /// The grant's authorizations in force, only that of `runner` when one is named, and the
    /// grant's own status when none is reported.
    fn new(grant: &'a MemberGrant, runner: Option<&str>) -> Self {
        let subject = grant_subject(grant);
        let authorizations: Vec<_> = grant_runners(grant)
            .into_iter()
            .filter(|(id, _)| runner.is_none_or(|wanted| *id == wanted))
            .map(|(runner_id, entry)| RunnerView {
                runner_id,
                access: entry.access,
                status: MemberStatus::with_reset(entry.status(grant), subject, entry.resets_at()),
            })
            .collect();
        let identity_id = match grant.kind {
            MemberGrantKind::ProviderCredentialKindOAuth => grant.identity_id.as_deref(),
            MemberGrantKind::ProviderCredentialKindNative => None,
        };
        Self {
            id: &grant.id,
            state: grant.state.as_str(),
            generation: grant.generation,
            organization_id: grant.organization_id.as_deref(),
            identity_id,
            status: (authorizations.is_empty()
                && (runner.is_some() || grant.authorizations.is_empty()))
            .then(|| MemberStatus::new(grant_authorization_status(grant, None), subject)),
            authorizations,
        }
    }
}

impl ProviderView<'_> {
    /// The credentials beneath a requirement, each next action with the command it names.
    pub(super) fn write_human(&self, output: &mut impl Write) -> io::Result<()> {
        writeln!(output, "  credentials of {}:", self.provider)?;
        if let Some(status) = &self.status {
            writeln!(output, "    none held")?;
            status.write_human(output, "    ")?;
        }
        for grant in &self.credentials {
            write!(
                output,
                "    credential {} · {} · generation {}",
                grant.id, grant.state, grant.generation
            )?;
            if let Some(id) = grant.identity_id {
                write!(output, " · identity {id}")?;
            }
            if let Some(id) = grant.organization_id {
                write!(output, " · organization {id}")?;
            }
            writeln!(output)?;
            for authorization in &grant.authorizations {
                writeln!(
                    output,
                    "      runner {} ({})",
                    authorization.runner_id,
                    authorization.access.as_str()
                )?;
                authorization.status.write_human(output, "        ")?;
            }
            if let Some(status) = &grant.status {
                status.write_human(output, "      ")?;
            }
        }
        Ok(())
    }
}
