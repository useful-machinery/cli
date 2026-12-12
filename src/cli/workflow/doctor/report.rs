//! The report of `useful workflow doctor`: the credentials a workflow tree declares, each judged
//! met, failing or unverified on what Cloud showed of the organization's connections and, with
//! `--runner`, of grants, sign-ins, keys and host declarations on that runner, with what the
//! member holds beside each provider and any differences between declared and inferred needs,
//! printed as a checklist or a JSON document.

use std::collections::BTreeMap;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use anyhow::Context;
use serde::Serialize;

use crate::cli::account::grant::runner_supply::{Key, Provision, RunnerSupply, Source};
use crate::exit_code::ExitCode;
use useful_api::{
    CredentialOwner, HostCredentialCloudProvider, MemberGrant, MemberGrantState,
    ProviderCredentialMethod,
};
use useful_execution::ClaudeCodeCloudProvider;
use useful_runner::{
    CredentialKind, CredentialOrigin, CredentialRequirement, Declaration, DeclarationKind,
    DerivedCredentials, Difference, IntegrationDifference, Node, NodeKind, OriginDeclaration,
    ReadinessCode, RepositorySource, UnknownDeclaration, WorkflowCredentials,
    read_workflow_credentials,
};

use super::grants::{Failing, Held, OnRunner, ProviderView, Shortfall};
use super::slack::{self, Bindings, ReadFailure, SlackFinding};

/// The credentials the tree under `source_root` needs, or `None` once the first file that does
/// not resolve was rejected as `useful workflow validate` rejects it.
pub(super) fn derive(
    source_root: &Path,
    workflow_files: &[PathBuf],
    repository: RepositorySource,
    json: bool,
) -> anyhow::Result<Option<DerivedCredentials>> {
    match read_workflow_credentials(source_root, workflow_files, repository) {
        Ok(derived) => Ok(Some(derived)),
        Err(failure) => {
            if json {
                crate::cli::workflow::validate::write_json_invalid(&failure)
            } else {
                crate::cli::workflow::validate::write_human_invalid(&failure)
            }
            .context("write workflow validation result")?;
            Ok(None)
        }
    }
}

const MET: &str = "met";

/// What meets a requirement, in the order the doctor considers them.
#[derive(Clone, Copy)]
enum MetBy {
    Credential,
    Organization,
    Connection,
}

impl MetBy {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Credential => "credential",
            Self::Organization => "organization",
            Self::Connection => "integration",
        }
    }
}

/// A requirement as the report judges it: its state, its code, what meets it when it is met,
/// and what the operator can do about it.
struct Verdict {
    state: &'static str,
    code: &'static str,
    met_by: Option<MetBy>,
    next_action: String,
}

impl Verdict {
    fn met(met_by: MetBy, code: &'static str, next_action: String) -> Self {
        Self {
            state: MET,
            code,
            met_by: Some(met_by),
            next_action,
        }
    }

    /// Whether the requirement fails the report.
    fn fails(&self) -> bool {
        !matches!(self.state, MET | "unverified")
    }
}

#[derive(Clone, Copy)]
enum Requirement<'a> {
    Provider(&'a CredentialRequirement),
    Secret(&'a str, &'a [CredentialOrigin]),
}

impl<'a> Requirement<'a> {
    fn provider(self) -> Option<&'a CredentialRequirement> {
        match self {
            Self::Provider(requirement) => Some(requirement),
            Self::Secret(..) => None,
        }
    }

    fn key(self) -> Option<&'a str> {
        match self {
            Self::Provider(_) => None,
            Self::Secret(key, _) => Some(key),
        }
    }

    fn origins(self) -> &'a [CredentialOrigin] {
        match self {
            Self::Provider(requirement) => &requirement.origins,
            Self::Secret(_, origins) => origins,
        }
    }

    fn kind(self) -> &'a str {
        self.provider()
            .map_or("secret", |provider| provider.kind.as_str())
    }

    fn verdict(self, report: &Report<'_>) -> Verdict {
        let key = match self {
            Self::Provider(requirement) => return report.verdict(requirement),
            Self::Secret(key, _) => key,
        };
        let org_option = report
            .organization
            .map_or_else(String::new, |org| format!(" --org {org}"));
        let code = ReadinessCode::RunnerUnverified;
        Verdict {
            state: code.state(),
            code: code.as_str(),
            met_by: None,
            next_action: format!(
                "Store your secret with useful account credential connect --secret {key}, or store the organization's secret with useful org credential connect --secret {key}{org_option}."
            ),
        }
    }
}

/// The derivation's result, after any Cloud reads, and what the report names beside it.
pub(super) struct Report<'a> {
    pub(super) credentials: WorkflowCredentials,
    pub(super) required_secrets: BTreeMap<String, Vec<CredentialOrigin>>,
    /// Where a declaring file's integrations and the inference differ, when a named file
    /// declares them; they change no requirement, count or exit status.
    pub(super) differences: Option<Vec<IntegrationDifference>>,
    /// Slack warnings, present when a named file declares a Slack block.
    pub(super) slack: Option<Vec<SlackFinding>>,
    /// The organization in effect, for the next actions, when Cloud was asked.
    pub(super) organization: Option<&'a str>,
    /// The project in effect, for the next actions.
    pub(super) project: Option<&'a str>,
    /// The member's grants, when they were read.
    pub(super) grants: Option<Held<'a>>,
    /// API keys and declarations read for an unserved coding agent, when needed.
    pub(super) supply: Option<RunnerSupply>,
    /// The deployment asked, when a read was made.
    pub(super) deployment: Option<&'a str>,
}

impl<'a> Report<'a> {
    /// The report of a derivation no Cloud read was made for.
    pub(super) fn unread(derived: DerivedCredentials, bindings: &Bindings) -> Self {
        let slack = slack::unread(&derived.slack, bindings, ReadFailure::NotSignedIn);
        Self::from_derived(derived, slack)
    }

    pub(super) fn from_derived(
        derived: DerivedCredentials,
        slack: Option<Vec<SlackFinding>>,
    ) -> Self {
        Self {
            credentials: derived.reported,
            required_secrets: derived.required_secrets,
            differences: derived.differences,
            slack,
            organization: None,
            project: None,
            grants: None,
            supply: None,
            deployment: None,
        }
    }

    fn requirements(&self) -> impl Iterator<Item = Requirement<'_>> {
        self.credentials
            .requirements
            .iter()
            .map(Requirement::Provider)
            .chain(
                self.required_secrets
                    .iter()
                    .map(|(key, origins)| Requirement::Secret(key, origins)),
            )
    }

    fn credential<'b>(&'b self, requirement: Requirement<'b>) -> Option<ProviderView<'b>> {
        self.grants
            .as_ref()?
            .of(&requirement.provider()?.kind, self.organization)
    }

    /// With a runner named, the member's usable credentials take precedence.
    /// A coding agent may also be served by an API key or a host declaration; an integration
    /// takes the state of its Cloud read before falling back to the member's grant status.
    fn verdict(&self, requirement: &CredentialRequirement) -> Verdict {
        if matches!(requirement.kind, CredentialKind::Provider(_)) {
            return self
                .provider_verdict(requirement)
                .unwrap_or_else(|| self.read_verdict(requirement));
        }
        let runner = self.grants.as_ref().and_then(Held::runner);
        let on_runner = self
            .grants
            .as_ref()
            .and_then(|held| held.on_runner(&requirement.kind));
        let title = requirement.kind.title();
        let runner_name = runner.unwrap_or("RUNNER");
        let shortfall = match on_runner {
            Some(OnRunner::Grant) => {
                return Verdict::met(
                    MetBy::Credential,
                    "credential_usable",
                    format!("A {title} credential of yours is in place on runner {runner_name}."),
                );
            }
            Some(OnRunner::Shortfall(shortfall)) => Some(shortfall),
            None => None,
        };
        if requirement.code == ReadinessCode::RunnerUnverified && requirement.cloud().is_some() {
            return Verdict::met(
                MetBy::Connection,
                "integration_ready",
                requirement.next_action(self.organization, self.project),
            );
        }
        // A missing installation does not prevent using an organization-managed GitHub grant.
        let missing_installation_with_own_row = requirement.kind == CredentialKind::Github
            && requirement.code == ReadinessCode::NotConnected
            && self
                .grants
                .as_ref()
                .is_some_and(Held::uses_organization_github);
        match shortfall {
            Some(shortfall)
                if missing_installation_with_own_row
                    || (!requirement.fails()
                        && !matches!(
                            requirement.code,
                            ReadinessCode::NotPermitted | ReadinessCode::ProviderUnavailable
                        )) =>
            {
                self.runner_verdict(requirement, runner_name, shortfall)
            }
            _ => self.read_verdict(requirement),
        }
    }

    fn read_verdict(&self, requirement: &CredentialRequirement) -> Verdict {
        Verdict {
            state: requirement.state(),
            code: requirement.code.as_str(),
            met_by: None,
            next_action: requirement.next_action(self.organization, self.project),
        }
    }

    /// Judge a provider whose row Cloud serves. With no applicable row or credential read,
    /// the requirement keeps its readiness code.
    fn provider_verdict(&self, requirement: &CredentialRequirement) -> Option<Verdict> {
        let held = self.grants.as_ref()?;
        let provider = held.provider_for(&requirement.kind)?;
        let member = held.member_grant(provider);
        let active = |grant: &MemberGrant| grant.state == MemberGrantState::CredentialStateActive;
        let name = provider.name();
        if held.on_runner(&requirement.kind).map_or_else(
            || member.is_some_and(active),
            |on_runner| matches!(on_runner, OnRunner::Grant),
        ) {
            return Some(Verdict::met(
                MetBy::Credential,
                "credential_usable",
                format!("Your active {name} credential meets this requirement."),
            ));
        }
        let organization = held.organization_credential(provider);
        if organization.is_some_and(active) {
            return Some(Verdict::met(
                MetBy::Organization,
                "organization_credential_usable",
                format!("The organization's active {name} credential meets this requirement."),
            ));
        }

        let org_option = self
            .organization
            .map_or_else(String::new, |org| format!(" --org {org}"));
        let needs_attention =
            |grant: &&MemberGrant| grant.state == MemberGrantState::CredentialStateNeedsAttention;
        let reconnect = member
            .filter(needs_attention)
            .map(|grant| {
                format!(
                    "Reconnect your {name} credential with useful account credential reconnect {}.",
                    grant.id
                )
            })
            .or_else(|| {
                organization.filter(needs_attention).map(|grant| {
                    let client_id_option = if grant.method
                        == Some(ProviderCredentialMethod::ProviderCredentialMethodClientCredentials)
                    {
                        " --client-id CLIENT_ID"
                    } else {
                        ""
                    };
                    format!(
                        "An organization owner can reconnect the organization's {name} credential with useful org credential reconnect {name}{client_id_option}{org_option}."
                    )
                })
            });
        if let Some(next_action) = reconnect {
            return Some(Verdict {
                state: Failing::NeedsAttention.as_str(),
                code: "credential_needs_attention",
                met_by: None,
                next_action,
            });
        }
        let member_org = if provider.organization_id().is_some() {
            &org_option
        } else {
            ""
        };
        Some(Verdict {
            state: Failing::Missing.as_str(),
            code: "credential_not_connected",
            met_by: None,
            next_action: format!(
                "Connect your {name} credential with useful account credential connect {name}{member_org}, or have an organization owner connect the organization's with useful org credential connect {name}{org_option}."
            ),
        })
    }

    /// What an API key or a host declaration makes of a coding agent no sign-in serves on the
    /// runner. Neither counts for a requirement some named workflow leaves undeclared, since a
    /// runner uses them only for a workflow that declares the agent.
    fn runner_verdict(
        &self,
        requirement: &CredentialRequirement,
        runner: &str,
        mut shortfall: Shortfall,
    ) -> Verdict {
        let kind = requirement.kind;
        let supply = self
            .supply
            .as_ref()
            .filter(|_| requirement.declared())
            .and_then(|supply| supply.on_runner(kind, runner));
        match supply {
            Some(Provision::Usable(source)) => {
                let (met_by, code, description) = match source {
                    Source::Key(Key {
                        owner: CredentialOwner::CredentialOwnerMember,
                        service,
                    }) => (
                        MetBy::Credential,
                        "credential_usable",
                        format!("Your {service} API key is usable"),
                    ),
                    Source::Key(key) => (
                        MetBy::Organization,
                        "organization_key_usable",
                        format!("The organization's {} API key is usable", key.service),
                    ),
                    Source::Declaration(provider) => (
                        MetBy::Organization,
                        "declared_host_ready",
                        format!("The organization's {provider} credential is declared"),
                    ),
                };
                return Verdict::met(met_by, code, format!("{description} on runner {runner}."));
            }
            Some(Provision::NeedsAttention(source))
                if shortfall.state != Failing::NeedsAttention =>
            {
                (shortfall.code, shortfall.next_action) = match source {
                    Source::Key(key) => (
                        "credential_needs_attention",
                        format!(
                            "Reconnect the API key with `{}`.",
                            self.key_reconnect_command(key)
                        ),
                    ),
                    Source::Declaration(provider) => {
                        let cloud = match provider {
                            HostCredentialCloudProvider::Bedrock => {
                                ClaudeCodeCloudProvider::Bedrock
                            }
                            HostCredentialCloudProvider::Vertex => ClaudeCodeCloudProvider::Vertex,
                            HostCredentialCloudProvider::Foundry => {
                                ClaudeCodeCloudProvider::Foundry
                            }
                        };
                        let selectors = cloud.selectors().join("` or `");
                        (
                            "declared_host_not_ready",
                            format!(
                                "Check the {provider} credential and `{selectors}` in the runner service's environment, then run `useful runner sync` on the host."
                            ),
                        )
                    }
                };
                shortfall.state = Failing::NeedsAttention;
            }
            _ if shortfall.code == "credential_not_connected" => {
                if let Some(service) = kind.key_service() {
                    shortfall.next_action.push_str(&format!(
                        ". A workflow that declares `{}` under `requires.integrations` can also use an API key. Connect one with `useful account credential connect {service}`.",
                        kind.as_str()
                    ));
                }
            }
            _ => {}
        }
        Verdict {
            state: shortfall.state.as_str(),
            code: shortfall.code,
            met_by: None,
            next_action: shortfall.next_action,
        }
    }

    fn key_reconnect_command(&self, key: Key) -> String {
        let service = key.service;
        match key.owner {
            CredentialOwner::CredentialOwnerMember => {
                format!("useful account credential reconnect {service}")
            }
            CredentialOwner::CredentialOwnerOrganization => {
                let organization = self
                    .organization
                    .map_or_else(String::new, |named| format!(" --org {named}"));
                format!("useful org credential reconnect {service}{organization}")
            }
        }
    }

    /// The requirements by state, and the unknown entries.
    fn summary(&self) -> Summary {
        let mut summary = Summary {
            unknown: self.credentials.unknown.len(),
            unverified: self.required_secrets.len(),
            ..Summary::default()
        };
        for requirement in &self.credentials.requirements {
            let count = match self.verdict(requirement).state {
                MET => &mut summary.met,
                "missing" => &mut summary.missing,
                "needs_attention" => &mut summary.needs_attention,
                _ => &mut summary.unverified,
            };
            *count += 1;
        }
        summary
    }

    /// Whether a requirement reads `missing` or `needs_attention`.
    fn fails(&self) -> bool {
        self.credentials
            .requirements
            .iter()
            .any(|requirement| self.verdict(requirement).fails())
    }

    /// Writes the report; the command fails when a requirement does.
    pub(super) fn write(&self, json: bool) -> anyhow::Result<ExitCode> {
        if json {
            super::super::super::write_pretty_json(&JsonReport::from_report(self))
                .context("write JSON workflow doctor report")?;
        } else {
            let stdout = io::stdout();
            let mut stdout = stdout.lock();
            write_human_report_to(&mut stdout, self).context("write workflow doctor report")?;
        }
        Ok(if self.fails() {
            ExitCode::GeneralFailure
        } else {
            ExitCode::Success
        })
    }
}

/// The requirements counted by state, and the unknown entries.
#[derive(Default)]
struct Summary {
    met: usize,
    missing: usize,
    needs_attention: usize,
    unverified: usize,
    unknown: usize,
}

fn write_human_report_to(output: &mut impl Write, report: &Report<'_>) -> io::Result<()> {
    let credentials = &report.credentials;
    writeln!(output, "Useful Machinery workflow doctor")?;
    writeln!(output)?;
    for workflow in &credentials.workflows {
        writeln!(output, "workflow: {workflow}")?;
    }
    if let Some(deployment) = report.deployment {
        writeln!(output, "deployment: {deployment}")?;
    }
    writeln!(output)?;

    let mut requirements = report.requirements().peekable();
    if requirements.peek().is_none() {
        writeln!(output, "✓ The workflows declare no credentials.")?;
        writeln!(output)?;
    }
    for requirement in requirements {
        write_requirement(output, requirement, report)?;
    }

    if !credentials.unknown.is_empty() {
        writeln!(output, "── unknown ──")?;
        writeln!(
            output,
            "These declarations may use credentials the workflows do not name."
        )?;
        // The entries of no workflow file come last, under their own heading.
        let mut current_group = None;
        for entry in &credentials.unknown {
            let group = group_label(entry);
            if current_group != Some(group) {
                writeln!(output, "{group}")?;
                current_group = Some(group);
            }
            writeln!(output, "  {}", describe(entry))?;
        }
        writeln!(output)?;
    }

    if let Some(differences) = report.differences.as_deref()
        && !differences.is_empty()
    {
        writeln!(output, "── differences ──")?;
        writeln!(
            output,
            "The declared integrations differ from what the workflows' other declarations call for."
        )?;
        let mut current_workflow = None;
        for difference in differences {
            if current_workflow != Some(&difference.workflow) {
                writeln!(output, "{}", difference.workflow)?;
                current_workflow = Some(&difference.workflow);
            }
            writeln!(output, "  ! {}", describe_difference(difference))?;
        }
        writeln!(output)?;
    }

    if let Some(findings) = &report.slack {
        slack::write_human(output, findings)?;
    }

    let summary = report.summary();
    writeln!(output, "── summary ──")?;
    writeln!(output, "met: {}", summary.met)?;
    writeln!(output, "missing: {}", summary.missing)?;
    writeln!(output, "needs attention: {}", summary.needs_attention)?;
    writeln!(output, "unverified: {}", summary.unverified)?;
    writeln!(output, "unknown: {}", summary.unknown)?;
    if let Some(differences) = &report.differences {
        writeln!(output, "differences: {}", differences.len())?;
    }
    Ok(())
}

/// `<provider id> · not declared · needed by: <origins>`, or `<provider id> · declared · not
/// otherwise called for`, without the workflow file. The provider id is the key of
/// `requires.integrations` to declare or the one declared, `gitlab.com` for the kind
/// `gitlab`.
fn describe_difference(difference: &IntegrationDifference) -> String {
    let provider = difference.integration.as_str();
    match difference.difference {
        Difference::InferredNotDeclared => {
            let origins = difference
                .origins
                .iter()
                .map(|origin| format!("{} · {}", group_label(origin), describe(origin)))
                .collect::<Vec<_>>();
            format!(
                "{provider} · not declared · needed by: {}",
                origins.join("; ")
            )
        }
        Difference::DeclaredNotInferred => {
            format!("{provider} · declared · not otherwise called for")
        }
    }
}

fn write_requirement(
    output: &mut impl Write,
    requirement: Requirement<'_>,
    report: &Report<'_>,
) -> io::Result<()> {
    let verdict = requirement.verdict(report);
    let marker = match verdict.met_by {
        Some(_) => '✓',
        None if verdict.fails() => '✗',
        None => '!',
    };
    let title = match requirement {
        Requirement::Provider(requirement) => requirement.kind.title(),
        Requirement::Secret(key, _) => key,
    };
    writeln!(output, "{marker} {title}")?;
    writeln!(output, "  kind: {}", requirement.kind())?;
    writeln!(output, "  state: {}", verdict.state)?;
    if let Some(met_by) = verdict.met_by {
        writeln!(output, "  met by: {}", met_by.as_str())?;
    }
    writeln!(output, "  code: {}", verdict.code)?;
    if let Some(cloud) = requirement
        .provider()
        .and_then(CredentialRequirement::cloud)
    {
        writeln!(output, "  cloud: {cloud}")?;
    }
    for origin in requirement.origins() {
        writeln!(
            output,
            "  needed by: {} · {}",
            group_label(origin),
            describe(origin)
        )?;
    }
    writeln!(output)?;
    writeln!(output, "  {}", verdict.next_action)?;
    if let Some(held) = report.credential(requirement) {
        writeln!(output)?;
        held.write_human(output)?;
    }
    writeln!(output)
}

/// The human label of a declaration; the JSON document carries its stable identifier.
pub(in crate::cli) trait HumanLabel {
    fn label(self) -> &'static str;
}

impl HumanLabel for OriginDeclaration {
    fn label(self) -> &'static str {
        match self {
            Self::Integration => "declared integration",
            Self::RequiredSecret => "required secret",
            Self::AgentProfile => "agent profile",
            Self::ForwardedVariable => "forwarded variable",
            Self::Binding => "binding",
            Self::Mirror => "Linear mirror",
            Self::RequiredTool => "required tool",
            Self::Repository => "repository",
        }
    }
}

impl HumanLabel for UnknownDeclaration {
    fn label(self) -> &'static str {
        match self {
            Self::Command => "command",
            Self::Agent => "agent",
            Self::PiHarness => "Pi harness",
            Self::ForwardedVariable => "forwarded variable",
            Self::ConnectionBinding => "connection binding",
            Self::Repository => "repository",
        }
    }
}

/// The workflow file a declaration sits in, or the source root for the repository's.
pub(in crate::cli) fn group_label<K>(entry: &Declaration<K>) -> &str {
    entry.workflow.as_deref().unwrap_or("source root")
}

/// `<node> · <declaration> [<name>]`, without the workflow file.
pub(in crate::cli) fn describe<K: DeclarationKind + HumanLabel>(entry: &Declaration<K>) -> String {
    let mut parts = Vec::new();
    if let Some(node) = &entry.node {
        parts.push(format!("{} {}", node_label(node.kind), node.id));
    }
    parts.push(match &entry.name {
        Some(name) => format!("{} {name}", entry.declaration.label()),
        None => entry.declaration.label().to_owned(),
    });
    parts.join(" · ")
}

const fn node_label(kind: NodeKind) -> &'static str {
    match kind {
        NodeKind::Step => "step",
        NodeKind::Finalizer => "finalizer",
        NodeKind::RecoveryHandler => "recovery handler",
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct JsonReport<'a> {
    schema_version: u8,
    command: &'static str,
    deployment: Option<&'a str>,
    workflows: &'a [String],
    requirements: Vec<JsonRequirement<'a>>,
    unknown: Vec<JsonDeclaration<'a>>,
    /// Present when a named file declares its integrations.
    #[serde(skip_serializing_if = "Option::is_none")]
    differences: Option<Vec<JsonDifference<'a>>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    slack: Option<&'a [SlackFinding]>,
    summary: JsonSummary,
}

impl<'a> JsonReport<'a> {
    fn from_report(report: &'a Report<'a>) -> Self {
        let credentials = &report.credentials;
        let summary = report.summary();
        Self {
            schema_version: 1,
            command: super::COMMAND_NAME,
            deployment: report.deployment,
            workflows: &credentials.workflows,
            requirements: report
                .requirements()
                .map(|requirement| JsonRequirement::from_requirement(requirement, report))
                .collect(),
            unknown: credentials
                .unknown
                .iter()
                .map(JsonDeclaration::from_declaration)
                .collect(),
            differences: report.differences.as_ref().map(|differences| {
                differences
                    .iter()
                    .map(JsonDifference::from_difference)
                    .collect()
            }),
            slack: report.slack.as_deref(),
            summary: JsonSummary {
                met: summary.met,
                missing: summary.missing,
                needs_attention: summary.needs_attention,
                unverified: summary.unverified,
                unknown: summary.unknown,
                differences: report.differences.as_ref().map(Vec::len),
            },
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct JsonRequirement<'a> {
    kind: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    key: Option<&'a str>,
    state: &'static str,
    /// What meets the requirement, present only when it is met.
    #[serde(skip_serializing_if = "Option::is_none")]
    met_by: Option<&'static str>,
    code: &'static str,
    /// Present on the kinds Cloud holds: `github`, `gitlab` and `linear`.
    #[serde(skip_serializing_if = "Option::is_none")]
    cloud: Option<&'static str>,
    next_action: String,
    origins: Vec<JsonDeclaration<'a>>,
    /// What the member holds of the kind's provider, when the credentials were read.
    #[serde(skip_serializing_if = "Option::is_none")]
    credential: Option<ProviderView<'a>>,
}

impl<'a> JsonRequirement<'a> {
    fn from_requirement(requirement: Requirement<'a>, report: &'a Report<'a>) -> Self {
        let verdict = requirement.verdict(report);
        Self {
            kind: requirement.kind(),
            key: requirement.key(),
            state: verdict.state,
            met_by: verdict.met_by.map(MetBy::as_str),
            code: verdict.code,
            cloud: requirement
                .provider()
                .and_then(CredentialRequirement::cloud),
            next_action: verdict.next_action,
            origins: requirement
                .origins()
                .iter()
                .map(JsonDeclaration::from_declaration)
                .collect(),
            credential: report.credential(requirement),
        }
    }
}

#[derive(Serialize)]
struct JsonDifference<'a> {
    difference: &'static str,
    workflow: &'a str,
    kind: &'a str,
    integration: &'a str,
    /// The declarations that call for the kind, on `inferred_not_declared`.
    #[serde(skip_serializing_if = "Option::is_none")]
    origins: Option<Vec<JsonDeclaration<'a>>>,
}

impl<'a> JsonDifference<'a> {
    fn from_difference(difference: &'a IntegrationDifference) -> Self {
        Self {
            difference: difference.difference.as_str(),
            workflow: &difference.workflow,
            kind: difference.kind.as_str(),
            integration: difference.integration.as_str(),
            origins: match difference.difference {
                Difference::InferredNotDeclared => Some(
                    difference
                        .origins
                        .iter()
                        .map(JsonDeclaration::from_declaration)
                        .collect(),
                ),
                Difference::DeclaredNotInferred => None,
            },
        }
    }
}

#[derive(Serialize)]
pub(in crate::cli) struct JsonDeclaration<'a> {
    declaration: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    workflow: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    node: Option<JsonNode<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<&'a str>,
}

impl<'a> JsonDeclaration<'a> {
    pub(in crate::cli) fn from_declaration<K: DeclarationKind>(entry: &'a Declaration<K>) -> Self {
        Self {
            declaration: entry.declaration.as_str(),
            workflow: entry.workflow.as_deref(),
            node: entry.node.as_ref().map(JsonNode::from_node),
            name: entry.name.as_deref(),
        }
    }
}

#[derive(Serialize)]
struct JsonNode<'a> {
    kind: &'static str,
    id: &'a str,
}

impl<'a> JsonNode<'a> {
    fn from_node(node: &'a Node) -> Self {
        Self {
            kind: node.kind.as_str(),
            id: &node.id,
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct JsonSummary {
    met: usize,
    missing: usize,
    needs_attention: usize,
    unverified: usize,
    unknown: usize,
    /// Present when a named file declares its integrations.
    #[serde(skip_serializing_if = "Option::is_none")]
    differences: Option<usize>,
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{
        CredentialKind, CredentialRequirement, DerivedCredentials, JsonReport, ReadinessCode,
        Report, WorkflowCredentials,
    };

    #[test]
    fn the_report_counts_expired_credentials_and_missing_scopes_together() {
        let credentials = WorkflowCredentials {
            workflows: Vec::new(),
            requirements: vec![
                CredentialRequirement {
                    kind: CredentialKind::Gitlab,
                    code: ReadinessCode::CredentialExpired,
                    origins: Vec::new(),
                },
                CredentialRequirement {
                    kind: CredentialKind::Linear,
                    code: ReadinessCode::ScopeMissing,
                    origins: Vec::new(),
                },
            ],
            unknown: Vec::new(),
        };
        let report = Report::unread(
            DerivedCredentials {
                inferred: credentials.clone(),
                reported: credentials,
                differences: None,
                required_secrets: Default::default(),
                slack: Vec::new(),
            },
            &super::Bindings::new(),
        );
        let json =
            serde_json::to_value(JsonReport::from_report(&report)).expect("serialize report");
        assert_eq!(
            json["summary"],
            json!({"met": 0, "missing": 0, "needsAttention": 2, "unverified": 0, "unknown": 0})
        );
        assert!(report.fails());
    }
}
