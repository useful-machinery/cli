//! The signed-in member's grants and sign-ins beside each requirement of `useful workflow doctor`.
//! With `--runner`, the doctor judges whether the runner's host or the member's credentials meet
//! each requirement.

use std::io::{self, Write};

use serde::Serialize;

use useful_api::{CredentialState, MemberGrant, MemberGrantKind, RunnerSignIn};
use useful_runner::CredentialKind;
use useful_support::RunnerCredentialState;

use super::super::super::account::grant;
use super::super::super::account::grant::projection::{
    MemberStatus, Provider, grant_binding, project_sign_in,
};

/// The member's credentials as read for one invocation and the runner `--runner` named.
pub(super) struct Held<'a> {
    credentials: grant::HeldCredentials,
    runner: Option<&'a str>,
}

/// What the runner `--runner` names makes of a requirement.
pub(super) enum OnRunner {
    /// The runner's host supplies the coding agent itself.
    Host,
    /// A credential of the member's is usable there.
    Grant,
    /// No credential is usable there, for the reason given.
    Shortfall(Shortfall),
}

impl<'a> Held<'a> {
    pub(super) const fn new(credentials: grant::HeldCredentials, runner: Option<&'a str>) -> Self {
        Self {
            credentials,
            runner,
        }
    }

    /// The runner `--runner` named, by ID.
    pub(super) const fn runner(&self) -> Option<&'a str> {
        self.runner
    }

    pub(super) const fn uses_organization_github(&self) -> bool {
        self.credentials.github_organization.is_some()
    }
}

impl Held<'_> {
    /// The member's grants of `provider`.
    fn of_provider(&self, provider: Provider<'static>) -> impl Iterator<Item = &MemberGrant> {
        let row = self
            .credentials
            .github_organization
            .as_ref()
            .map(|org| org.id.as_str());
        self.credentials.grants.iter().filter(move |grant| {
            if provider.name() == "github" {
                Provider::Grant("github", row).has_grant(grant)
            } else {
                grant.provider.as_str() == provider.name()
            }
        })
    }

    fn not_connected(&self, provider: Provider<'_>) -> MemberStatus {
        if provider.name() == "github"
            && let Some(organization) = &self.credentials.github_organization
        {
            return provider.not_connected_with_organization(Some(
                organization.slug.as_deref().unwrap_or(&organization.id),
            ));
        }
        provider.not_connected(self.runner)
    }

    fn not_connected_on_runner(&self, provider: Provider<'_>) -> OnRunner {
        OnRunner::Shortfall(Shortfall::new(
            "credential_not_connected",
            Failing::Missing,
            &self.not_connected(provider),
        ))
    }

    fn sign_ins(&self) -> impl Iterator<Item = &RunnerSignIn> {
        self.credentials
            .sign_ins
            .iter()
            .filter(|sign_in| sign_in.ended_at.is_none())
    }

    /// What the member holds of the provider `kind` names.
    pub(super) fn of(&self, kind: CredentialKind) -> ProviderView<'_> {
        let provider = Provider::of_kind(kind);
        let credentials: Vec<_> = if kind == CredentialKind::ClaudeCode {
            self.sign_ins()
                .map(|record| {
                    CredentialView::SignIn(SignInView {
                        record,
                        status: project_sign_in(record),
                    })
                })
                .collect()
        } else {
            self.of_provider(provider)
                .map(|grant| CredentialView::Grant(GrantView::new(grant, self.runner)))
                .collect()
        };
        ProviderView {
            provider: provider.name(),
            status: credentials.is_empty().then(|| self.not_connected(provider)),
            credentials,
        }
    }

    /// What the runner `--runner` names makes of the requirement of `kind`, or `None` when no
    /// runner is named. Claude Code uses the member's sign-in on the runner. Codex can use a
    /// login the host supplies or the member's login on that runner. A grant is usable there
    /// when its runner state is `ready`, `unverified` or `pending`.
    pub(super) fn on_runner(&self, kind: CredentialKind) -> Option<OnRunner> {
        let runner = self.runner?;
        let provider = Provider::of_kind(kind);
        if kind == CredentialKind::ClaudeCode {
            return Some(
                match self.sign_ins().find(|sign_in| sign_in.runner_id == runner) {
                    Some(sign_in)
                        if sign_in.state == CredentialState::CredentialStateNeedsAttention =>
                    {
                        OnRunner::Shortfall(Shortfall::new(
                            "credential_needs_attention",
                            Failing::NeedsAttention,
                            &project_sign_in(sign_in),
                        ))
                    }
                    Some(_) => OnRunner::Grant,
                    None => self.not_connected_on_runner(provider),
                },
            );
        }
        if kind == CredentialKind::Codex
            && grant::host_supplies(&self.credentials.grants, kind, runner)
        {
            return Some(OnRunner::Host);
        }
        let nearest = self
            .of_provider(provider)
            .filter(|grant| {
                kind != CredentialKind::Codex || grant.runner_id.as_deref() == Some(runner)
            })
            .map(|grant| MemberStatus::for_grant(grant, grant_binding(grant).as_ref()))
            .min_by_key(|status| !usable(status.runner_state()));
        let Some(status) = nearest else {
            return Some(self.not_connected_on_runner(provider));
        };
        let (code, failing) = match status.runner_state() {
            RunnerCredentialState::Ready
            | RunnerCredentialState::Unverified
            | RunnerCredentialState::Pending => {
                return Some(OnRunner::Grant);
            }
            RunnerCredentialState::Refused | RunnerCredentialState::Exhausted => {
                ("credential_needs_attention", Failing::NeedsAttention)
            }
            RunnerCredentialState::NotDelivered => ("credential_not_ready", Failing::Missing),
        };
        Some(OnRunner::Shortfall(Shortfall::new(code, failing, &status)))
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

/// What the member holds of one provider, with a connect action when they hold nothing.
#[derive(Serialize)]
pub(super) struct ProviderView<'a> {
    provider: &'static str,
    credentials: Vec<CredentialView<'a>>,
    #[serde(flatten)]
    status: Option<MemberStatus>,
}

#[derive(Serialize)]
#[serde(untagged)]
enum CredentialView<'a> {
    Grant(GrantView<'a>),
    SignIn(SignInView<'a>),
}

#[derive(Serialize)]
struct SignInView<'a> {
    #[serde(flatten)]
    record: &'a RunnerSignIn,
    #[serde(flatten)]
    status: MemberStatus,
}

/// A grant as the doctor shows it: the fields of `useful account credential list`'s view that say
/// which credential it is, whose account it holds and its status on the named runner.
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
    #[serde(skip_serializing_if = "Option::is_none")]
    runner_id: Option<&'a str>,
    #[serde(flatten)]
    status: Option<MemberStatus>,
}

impl<'a> GrantView<'a> {
    fn new(grant: &'a MemberGrant, runner: Option<&str>) -> Self {
        let identity_id = match grant.kind {
            MemberGrantKind::ProviderCredentialKindOAuth => grant.identity_id.as_deref(),
            MemberGrantKind::ProviderCredentialKindNative => None,
        };
        let status_applies = grant
            .runner_id
            .as_deref()
            .is_none_or(|bound| runner.is_none_or(|runner| runner == bound));
        Self {
            id: &grant.id,
            state: grant.state.as_str(),
            generation: grant.generation,
            organization_id: grant.organization_id.as_deref(),
            identity_id,
            runner_id: grant.runner_id.as_deref(),
            status: status_applies
                .then(|| MemberStatus::for_grant(grant, grant_binding(grant).as_ref())),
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
        for credential in &self.credentials {
            match credential {
                CredentialView::Grant(grant) => grant.write_human(output)?,
                CredentialView::SignIn(sign_in) => sign_in.write_human(output)?,
            }
        }
        Ok(())
    }
}

impl GrantView<'_> {
    fn write_human(&self, output: &mut impl Write) -> io::Result<()> {
        write!(
            output,
            "    credential {} · {} · generation {}",
            self.id, self.state, self.generation
        )?;
        if let Some(id) = self.identity_id {
            write!(output, " · identity {id}")?;
        }
        if let Some(id) = self.organization_id {
            write!(output, " · organization {id}")?;
        }
        if let Some(id) = self.runner_id {
            write!(output, " · runner {id}")?;
        }
        writeln!(output)?;
        if let Some(status) = &self.status {
            status.write_human(output, "      ")?;
        }
        Ok(())
    }
}

impl SignInView<'_> {
    fn write_human(&self, output: &mut impl Write) -> io::Result<()> {
        let record = self.record;
        writeln!(
            output,
            "    sign-in {} · {} · generation {} · runner {} ({})",
            record.id, record.state, record.generation, record.runner_name, record.runner_id,
        )?;
        if let Some(reason) = record.reason {
            writeln!(output, "      reason: {reason}")?;
        }
        self.status.write_human(output, "      ")
    }
}
