//! The credentials a workflow tree declares it needs, read offline from its definitions and the
//! source root's `origin` remote or, when a project is in effect, the provider of the project's
//! repository, and the report that follows a named file's declared integrations in their place,
//! with where those integrations and the inference disagree. Nothing here runs a node, starts a
//! harness or reads the process environment; the one process started is the bounded
//! `git remote get-url origin`. The derivation gives every requirement its offline code; the
//! command, which alone may ask Cloud, replaces a provider's code with what the organization's
//! connections show, and the state, the `cloud` value and the next action follow from the code.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use useful_execution::{
    BindingKind, BindingValue, CommandRunner, IntegrationProvider, ResolutionFailure,
    ResolvedWorkflow, RootBlocks, ValidatedHarness, ValidatedRecoveryHandler, ValidatedStep,
    resolve_workflow_file,
};

use super::git::origin_remote_host;

/// A provider, harness or declared token service whose credential a workflow needs, in report
/// order.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum CredentialKind {
    Github,
    Gitlab,
    Linear,
    ClaudeCode,
    Codex,
    /// A token service, which only a declared integration calls for.
    Mergify,
    /// A token service, which only a declared integration calls for.
    Buildkite,
    /// A token service, which only a declared integration calls for.
    Cloudflare,
}

impl CredentialKind {
    /// Every kind, in report order.
    pub const ALL: [Self; 7] = [
        Self::Github,
        Self::Gitlab,
        Self::Linear,
        Self::ClaudeCode,
        Self::Codex,
        Self::Mergify,
        Self::Buildkite,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Github => "github",
            Self::Gitlab => "gitlab",
            Self::Linear => "linear",
            Self::ClaudeCode => "claude_code",
            Self::Codex => "codex",
            Self::Mergify => "mergify",
            Self::Buildkite => "buildkite",
            Self::Cloudflare => "cloudflare",
        }
    }

    /// The kind's name in a sentence or a heading.
    pub const fn title(self) -> &'static str {
        match self {
            Self::Github => "GitHub",
            Self::Gitlab => "GitLab",
            Self::Linear => "Linear",
            Self::ClaudeCode => "Claude Code",
            Self::Codex => "Codex",
            Self::Mergify => "Mergify",
            Self::Buildkite => "Buildkite",
            Self::Cloudflare => "Cloudflare",
        }
    }

    /// Whether Cloud holds the organization's connections for this kind; a harness is
    /// signed in on the runner host, which nothing reads, and nothing about a token service
    /// is verified.
    const fn held_by_cloud(self) -> bool {
        match self {
            Self::Github | Self::Gitlab | Self::Linear => true,
            Self::ClaudeCode | Self::Codex | Self::Mergify | Self::Buildkite | Self::Cloudflare => {
                false
            }
        }
    }

    /// Whether the kind is a token service, which a declared integration alone calls
    /// for.
    pub const fn is_token_service(self) -> bool {
        matches!(self, Self::Mergify | Self::Buildkite | Self::Cloudflare)
    }

    /// The kind a declared integration's provider id names.
    const fn of_integration(provider: IntegrationProvider) -> Self {
        match provider {
            IntegrationProvider::Github => Self::Github,
            IntegrationProvider::GitlabCom => Self::Gitlab,
            IntegrationProvider::Linear => Self::Linear,
            IntegrationProvider::ClaudeCode => Self::ClaudeCode,
            IntegrationProvider::Codex => Self::Codex,
            IntegrationProvider::Mergify => Self::Mergify,
            IntegrationProvider::Buildkite => Self::Buildkite,
            IntegrationProvider::Cloudflare => Self::Cloudflare,
        }
    }

    /// The kind's provider id, the one that declares it: `gitlab` is `gitlab.com`, the id a runner requires a credential of.
    pub fn provider_id(self) -> &'static str {
        self.integration().as_str()
    }

    /// The token service that supplies an API key to this coding agent.
    pub fn key_service(self) -> Option<&'static str> {
        crate::agent_login::grant_token::key_service(self.integration())
    }

    /// The provider id that declares this kind, the inverse of `of_integration`.
    const fn integration(self) -> IntegrationProvider {
        match self {
            Self::Github => IntegrationProvider::Github,
            Self::Gitlab => IntegrationProvider::GitlabCom,
            Self::Linear => IntegrationProvider::Linear,
            Self::ClaudeCode => IntegrationProvider::ClaudeCode,
            Self::Codex => IntegrationProvider::Codex,
            Self::Mergify => IntegrationProvider::Mergify,
            Self::Buildkite => IntegrationProvider::Buildkite,
            Self::Cloudflare => IntegrationProvider::Cloudflare,
        }
    }

    /// The code a requirement carries when no readiness check has run.
    const fn offline_code(self) -> ReadinessCode {
        if self.held_by_cloud() {
            ReadinessCode::NotChecked
        } else {
            ReadinessCode::RunnerUnverified
        }
    }
}

/// Why a requirement is in its state; the state, and for a kind Cloud holds the `cloud`
/// value, are derived from it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReadinessCode {
    /// No organization connection was read for a provider.
    NotChecked,
    /// The credential reaches a runner only on the runner host or, for a provider, only for a
    /// run: a harness sign-in, or a connection Cloud holds ready.
    RunnerUnverified,
    /// The organization has no connection of the kind other than deleted ones.
    NotConnected,
    /// The organization has a connection of the kind and none is active.
    IntegrationInactive,
    /// No active connection was granted every scope it requires.
    ScopeMissing,
    /// No connection of the kind is active and a connection's credential expired.
    CredentialExpired,
    /// Cloud refused the caller the read.
    NotPermitted,
    /// The named project's repository is unavailable.
    RepositoryUnavailable,
    /// The named project reports its repository provider's admission closed on the deployment,
    /// which no reconnection fixes.
    ProviderUnavailable,
}

impl ReadinessCode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotChecked => "not_checked",
            Self::RunnerUnverified => "runner_unverified",
            Self::NotConnected => "not_connected",
            Self::IntegrationInactive => "integration_inactive",
            Self::ScopeMissing => "scope_missing",
            Self::CredentialExpired => "credential_expired",
            Self::NotPermitted => "not_permitted",
            Self::RepositoryUnavailable => "repository_unavailable",
            Self::ProviderUnavailable => "provider_unavailable",
        }
    }

    pub const fn state(self) -> &'static str {
        match self {
            Self::NotChecked
            | Self::RunnerUnverified
            | Self::NotPermitted
            | Self::ProviderUnavailable => UNVERIFIED,
            Self::NotConnected => MISSING,
            Self::IntegrationInactive
            | Self::CredentialExpired
            | Self::RepositoryUnavailable
            | Self::ScopeMissing => NEEDS_ATTENTION,
        }
    }

    /// Whether a requirement with this code fails a readiness check.
    pub fn fails(self) -> bool {
        self.state() != UNVERIFIED
    }
}

const UNVERIFIED: &str = "unverified";
const MISSING: &str = "missing";
const NEEDS_ATTENTION: &str = "needs_attention";

/// The kind of workflow node a declaration sits on; a recovery handler takes its step's id.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum NodeKind {
    Step,
    Finalizer,
    RecoveryHandler,
}

impl NodeKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Step => "step",
            Self::Finalizer => "finalizer",
            Self::RecoveryHandler => "recovery_handler",
        }
    }
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Node {
    pub kind: NodeKind,
    pub id: String,
}

/// A declaration that calls for a requirement.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum OriginDeclaration {
    /// A named file's `requires.integrations` entry; `name` is the provider id as written. First,
    /// so a file's declared integration sorts before its other origins.
    Integration,
    /// An agent node's profile selects a harness; `name` is the profile.
    AgentProfile,
    /// A root `environmentPassthrough` name; `name` is the variable.
    ForwardedVariable,
    /// A root binding of a provider's kind; `name` is the binding key.
    Binding,
    /// A root `mirror.linear` block.
    Mirror,
    /// A root `requires.tools` entry; `name` is the tool.
    RequiredTool,
    /// The source root's repository, by its `origin` remote's host or, when a project is named,
    /// by the project's repository; `name` is `origin` or `project`.
    Repository,
}

/// A declaration from which no credential need can be read.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum UnknownDeclaration {
    /// A command node, whose program may use a credential nothing declares.
    Command,
    /// An agent node, whose agent may use a credential nothing declares.
    Agent,
    /// An agent node on Pi, whose model provider the profile does not name.
    PiHarness,
    /// A forwarded variable that reads as a credential of no known kind.
    ForwardedVariable,
    /// A root binding of kind `connection`, which names no provider; `name` is the key.
    ConnectionBinding,
    /// The source root's repository, whose `origin` remote names no known host or could not
    /// be read, or the named project, which has no repository; `name` is `origin` or `project`.
    Repository,
}

pub trait DeclarationKind: Copy + Ord {
    fn as_str(self) -> &'static str;
}

impl DeclarationKind for OriginDeclaration {
    fn as_str(self) -> &'static str {
        match self {
            Self::Integration => "integration",
            Self::AgentProfile => "agent_profile",
            Self::ForwardedVariable => "forwarded_variable",
            Self::Binding => "binding",
            Self::Mirror => "mirror",
            Self::RequiredTool => "required_tool",
            Self::Repository => "repository",
        }
    }
}

impl DeclarationKind for UnknownDeclaration {
    fn as_str(self) -> &'static str {
        match self {
            Self::Command => "command",
            Self::Agent => "agent",
            Self::PiHarness => "pi_harness",
            Self::ForwardedVariable => "forwarded_variable",
            Self::ConnectionBinding => "connection_binding",
            Self::Repository => "repository",
        }
    }
}

/// One declaration, in a workflow file or, with no `workflow`, of the whole report. The field
/// order is the sort order: workflow path, then declaration, then node, then name; a report
/// lists the declarations of no workflow file after the others.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Declaration<K> {
    pub workflow: Option<String>,
    pub declaration: K,
    pub node: Option<Node>,
    pub name: Option<String>,
}

pub type CredentialOrigin = Declaration<OriginDeclaration>;
pub type UnknownCredential = Declaration<UnknownDeclaration>;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CredentialRequirement {
    pub kind: CredentialKind,
    pub code: ReadinessCode,
    pub origins: Vec<CredentialOrigin>,
}

impl CredentialRequirement {
    pub const fn state(&self) -> &'static str {
        self.code.state()
    }

    /// Whether every named workflow that calls for the kind declares it under
    /// `requires.integrations`. A runner asks for a coding agent's API key, and uses a declared
    /// host credential, only for a workflow that does.
    pub fn declared(&self) -> bool {
        !self.origins.is_empty()
            && self
                .origins
                .iter()
                .all(|origin| origin.declaration == OriginDeclaration::Integration)
    }

    /// What Cloud showed of the organization's connections for a kind it holds, and `None` for
    /// a harness: `not_checked` without a read, `ready` for a connection it holds ready, and
    /// otherwise the state, which is `unverified` for a refused read or a closed provider
    /// admission.
    pub const fn cloud(&self) -> Option<&'static str> {
        if !self.kind.held_by_cloud() {
            return None;
        }
        Some(match self.code {
            ReadinessCode::NotChecked => "not_checked",
            ReadinessCode::RunnerUnverified => "ready",
            code => code.state(),
        })
    }

    /// Whether the requirement fails a readiness check.
    pub fn fails(&self) -> bool {
        self.code.fails()
    }

    /// What the operator can do about the requirement, for `organization` and `project`
    /// when they were named. It names commands, never a credential; for a token service it
    /// names the variable a step reads the token from and the commands that connect the
    /// service and authorize a runner for it.
    pub fn next_action(&self, organization: Option<&str>, project: Option<&str>) -> String {
        // The organization option of a `useful org credential` command, which acts in the
        // organization in effect when none was named.
        let org_option = organization.map_or_else(String::new, |named| format!(" --org {named}"));
        let title = self.kind.title();
        let show_repository = || {
            format!(
                "useful project show {}{org_option}",
                project.unwrap_or("PROJECT")
            )
        };
        let missing = self.code == ReadinessCode::NotConnected;
        // The command that lists the kind's integrations, and the remedy for one Cloud shows
        // missing, inactive or lacking a scope.
        let list = format!(
            "useful org credential list --provider {}{org_option}",
            self.kind.as_str()
        );
        let remedy = match self.kind {
            CredentialKind::Github => format!(
                "Connect the organization's GitHub App installation with useful org credential connect github{org_option}."
            ),
            CredentialKind::Gitlab if missing => format!(
                "Connect GitLab.com with useful org credential connect gitlab --token-file PATH --kind KIND{org_option}."
            ),
            CredentialKind::Gitlab => format!(
                "Replace the GitLab integration's token with useful org credential reconnect CREDENTIAL --token-file PATH --kind KIND{org_option}; {list} shows its ID."
            ),
            CredentialKind::Linear if missing => format!(
                "Connect a Linear workspace with useful org credential connect linear{org_option}."
            ),
            CredentialKind::Linear => format!(
                "Reauthorize the Linear integration with useful org credential reconnect CREDENTIAL{org_option}; {list} shows its ID."
            ),
            CredentialKind::Mergify | CredentialKind::Buildkite | CredentialKind::Cloudflare => {
                let id = self.kind.as_str();
                return format!(
                    "Nothing verifies the {title} token; a step reads it from {} when the runner offers one. Connect your own with useful account credential connect {id} and authorize a runner for it with useful account credential authorize {id} --runner RUNNER --yes, or the organization's with useful org credential connect {id}{org_option} and useful org credential authorize {id} --runner RUNNER{org_option} --yes.",
                    self.kind.integration().environment_names()[0]
                );
            }
            CredentialKind::ClaudeCode | CredentialKind::Codex => {
                let key_action = self.kind.key_service().map_or_else(String::new, |service| {
                    format!(" A workflow that declares {} under requires.integrations can also use an API key: connect one with useful account credential connect {service} and authorize it with useful account credential authorize {service} --runner RUNNER --yes.", self.kind.as_str())
                });
                return format!(
                    "Sign {title} in on the runner host as the user that runs useful runner serve, or give the runner your own login with useful account credential connect {} and useful account credential authorize CREDENTIAL --runner RUNNER --yes.{key_action} Name the runner with --runner RUNNER to check it.",
                    self.kind.as_str()
                );
            }
        };
        match self.code {
            ReadinessCode::NotChecked => format!(
                "Sign in with useful account login to have this check read the organization's {title} integrations from Cloud, or list them with {list}."
            ),
            // A runner uses the GitHub App installation only through an integration
            // authorization.
            ReadinessCode::RunnerUnverified if self.kind == CredentialKind::Github => format!(
                "Cloud holds a ready {title} integration. A runner uses it only for runs covered by an integration authorization. Authorize the runner with useful org credential authorize github --runner RUNNER --project {}{org_option} --yes.",
                project.unwrap_or("PROJECT")
            ),
            ReadinessCode::RunnerUnverified => format!(
                "Cloud holds a ready {title} integration and issues its credential to a runner only for a run."
            ),
            ReadinessCode::NotPermitted => format!(
                "This caller may not read the organization's {title} integrations; an organization owner can run this check."
            ),
            ReadinessCode::RepositoryUnavailable => format!(
                "The project's {title} repository is unavailable; check its connection and selection with {}.",
                show_repository()
            ),
            ReadinessCode::ProviderUnavailable => format!(
                "The deployment has closed {title} run admission for the project's repository; {} shows it.",
                show_repository()
            ),
            ReadinessCode::NotConnected
            | ReadinessCode::IntegrationInactive
            | ReadinessCode::ScopeMissing
            | ReadinessCode::CredentialExpired => remedy,
        }
    }
}

/// The credentials a workflow tree needs: the covered files by source-root-relative path,
/// one requirement per kind in kind order, and what the declarations cannot show.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WorkflowCredentials {
    pub workflows: Vec<String>,
    pub requirements: Vec<CredentialRequirement>,
    pub unknown: Vec<UnknownCredential>,
}

/// The recognition rules, kept in one table.
struct Recognition {
    /// A forwarded name holding one of these words reads as a credential.
    credential_words: &'static [&'static str],
    /// Whole forwarded names that read as a credential without such a word.
    credential_names: &'static [&'static str],
    /// Whole forwarded names and the kind they call for, read before the first word.
    named_credentials: &'static [(&'static str, CredentialKind)],
    /// The first word of a credential name and the kind it calls for.
    provider_words: &'static [(&'static str, CredentialKind)],
    /// A root `requires.tools` entry and the kind it calls for; other tools are ignored.
    required_tools: &'static [(&'static str, CredentialKind)],
    /// The host of the `origin` remote and the kind it calls for; other hosts are unknown.
    remote_hosts: &'static [(&'static str, CredentialKind)],
}

const RECOGNITION: Recognition = Recognition {
    credential_words: &["TOKEN", "KEY", "SECRET", "PASSWORD", "CREDENTIALS"],
    credential_names: &["CLAUDE_CONFIG_DIR", "CODEX_HOME"],
    named_credentials: &[
        ("USEFUL_LINEAR_ACCESS_TOKEN", CredentialKind::Linear),
        ("USEFUL_LINEAR_ACCESS_TOKEN_FILE", CredentialKind::Linear),
    ],
    provider_words: &[
        ("GITHUB", CredentialKind::Github),
        ("GH", CredentialKind::Github),
        ("GITLAB", CredentialKind::Gitlab),
        ("GLAB", CredentialKind::Gitlab),
        ("LINEAR", CredentialKind::Linear),
        ("ANTHROPIC", CredentialKind::ClaudeCode),
        ("CLAUDE", CredentialKind::ClaudeCode),
        ("OPENAI", CredentialKind::Codex),
        ("CODEX", CredentialKind::Codex),
    ],
    required_tools: &[
        ("gh", CredentialKind::Github),
        ("glab", CredentialKind::Gitlab),
    ],
    remote_hosts: &[
        ("github.com", CredentialKind::Github),
        ("gitlab.com", CredentialKind::Gitlab),
    ],
};

/// How a forwarded variable's name reads; only the name is read, never a value.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ForwardedVariable {
    Ignored,
    Unknown,
    Calls(CredentialKind),
}

fn classify_forwarded_variable(name: &str) -> ForwardedVariable {
    if let Some((_, kind)) = RECOGNITION
        .named_credentials
        .iter()
        .find(|(credential, _)| name.eq_ignore_ascii_case(credential))
    {
        return ForwardedVariable::Calls(*kind);
    }
    let is_credential = RECOGNITION
        .credential_names
        .iter()
        .any(|credential| name.eq_ignore_ascii_case(credential))
        || name.split('_').any(|word| {
            RECOGNITION
                .credential_words
                .iter()
                .any(|credential| word.eq_ignore_ascii_case(credential))
        });
    if !is_credential {
        return ForwardedVariable::Ignored;
    }
    let first_word = name.split('_').next().unwrap_or_default();
    RECOGNITION
        .provider_words
        .iter()
        .find(|(word, _)| first_word.eq_ignore_ascii_case(word))
        .map_or(ForwardedVariable::Unknown, |(_, kind)| {
            ForwardedVariable::Calls(*kind)
        })
}

/// Where the derivation learns the provider of the source root's repository.
pub enum RepositorySource {
    /// The host of the source root's `origin` remote, asked of `git` through the
    /// runner.
    OriginRemote(Arc<dyn CommandRunner>),
    /// The provider of the named project's repository, which the command read from Cloud, or
    /// `None` for a project with no repository; Git is not asked.
    Project(Option<CredentialKind>),
}

/// What the derivation yields for the named files. `inferred` reads every covered file's
/// declarations and the repository's, as the grant flow selects by them; `reported` is what the
/// doctor reports and asks Cloud about, in which a named file that declares its integrations is
/// reported by them. The two are equal when no named file carries the block. `differences` is
/// present, and empty when every declaration agrees, exactly when a named file declares its
/// integrations.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DerivedCredentials {
    pub inferred: WorkflowCredentials,
    pub reported: WorkflowCredentials,
    pub differences: Option<Vec<IntegrationDifference>>,
    /// The named files that declare a Slack block, in source-root-relative path order.
    pub slack: Vec<SlackDeclaration>,
}

/// A named workflow's Slack block, with its channel reference when written.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SlackDeclaration {
    pub workflow: String,
    pub channel: Option<SlackChannelBinding>,
}

/// The channel binding named by a Slack block and its declared text default.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SlackChannelBinding {
    pub binding: String,
    pub default: Option<String>,
}

/// How a declaring file's integrations and the inference over its files disagree on a kind.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Difference {
    /// The inference calls for a kind the file does not declare.
    InferredNotDeclared,
    /// The file declares an integration nothing else in it calls for.
    DeclaredNotInferred,
}

impl Difference {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InferredNotDeclared => "inferred_not_declared",
            Self::DeclaredNotInferred => "declared_not_inferred",
        }
    }
}

/// One kind on which a named file's `requires.integrations` and the inference over the files it
/// covers and the repository disagree. `integration` is the provider id to declare or the one
/// declared; `origins` are the inferred declarations that call for the kind, and empty for
/// `DeclaredNotInferred`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IntegrationDifference {
    pub difference: Difference,
    pub workflow: String,
    pub kind: CredentialKind,
    pub integration: IntegrationProvider,
    pub origins: Vec<CredentialOrigin>,
}

/// A named workflow file and the files it covers: itself and the files its `workflow` steps
/// name, by source-root-relative path.
struct Named {
    path: String,
    /// The provider ids of its `requires.integrations`, a root's declaration or a stage file's
    /// override alike; empty when it carries no block.
    integrations: BTreeSet<IntegrationProvider>,
    covers: BTreeSet<String>,
}

impl Named {
    fn declares(&self) -> bool {
        !self.integrations.is_empty()
    }

    /// Where its integrations and a reading of the files it covers and the repository disagree,
    /// in kind order. The reading's unknown entries are not differences, and a declared token
    /// service, which no reading derives, is compared with nothing.
    fn differences(
        &self,
        resolved: &BTreeMap<String, ResolvedWorkflow>,
        repository: &Repository,
    ) -> Vec<IntegrationDifference> {
        let mut reading = Reading::default();
        for (path, workflow) in resolved {
            if self.covers.contains(path) {
                reading.read_workflow(path, workflow);
            }
        }
        reading.read_repository(repository);
        let mut inferred = reading.origins;
        let mut differences = Vec::new();
        for provider in &self.integrations {
            let kind = CredentialKind::of_integration(*provider);
            if kind.is_token_service() {
                continue;
            }
            if inferred.remove(&kind).is_none() {
                differences.push(self.difference(
                    Difference::DeclaredNotInferred,
                    kind,
                    Vec::new(),
                ));
            }
        }
        for (kind, origins) in inferred {
            differences.push(self.difference(
                Difference::InferredNotDeclared,
                kind,
                in_report_order(origins),
            ));
        }
        differences.sort_by_key(|difference| difference.kind);
        differences
    }

    fn difference(
        &self,
        difference: Difference,
        kind: CredentialKind,
        origins: Vec<CredentialOrigin>,
    ) -> IntegrationDifference {
        IntegrationDifference {
            difference,
            workflow: self.path.clone(),
            kind,
            integration: kind.integration(),
            origins,
        }
    }
}

/// The source root's repository provider, asked once per derivation and given to each
/// reading; `name` is `origin` or `project`.
struct Repository {
    kind: Option<CredentialKind>,
    name: &'static str,
}

impl RepositorySource {
    fn read(self, source_root: &Path) -> Repository {
        match self {
            Self::OriginRemote(runner) => Repository {
                kind: remote_host_kind(origin_remote_host(runner.as_ref(), source_root).as_deref()),
                name: ORIGIN_REMOTE,
            },
            Self::Project(kind) => Repository {
                kind,
                name: PROJECT,
            },
        }
    }
}

/// Resolves each named workflow file and every file its `workflow` steps name, one level
/// deep, each once, and reads the credentials they declare, then names the repository's
/// provider from `repository`, asking it once. The first file that does not resolve ends the
/// read with its resolution failure, before Git is asked.
pub fn read_workflow_credentials(
    source_root: &Path,
    workflow_files: &[PathBuf],
    repository: RepositorySource,
) -> Result<DerivedCredentials, ResolutionFailure> {
    derive(source_root, workflow_files, repository).map(|(derived, _)| derived)
}

impl DerivedCredentials {
    /// `read_workflow_credentials`, beside every name the `environmentPassthrough` of a file
    /// it covers forwards, whether or not the name reads as a credential, which a runner
    /// checks against the names an assignment blocks. What the doctor reports
    /// is the same either way.
    pub fn read_with_forwarded_names(
        source_root: &Path,
        workflow_files: &[PathBuf],
        repository: RepositorySource,
    ) -> Result<(Self, BTreeSet<String>), ResolutionFailure> {
        derive(source_root, workflow_files, repository)
    }
}

/// The derivation of `read_workflow_credentials`, with the forwarded names.
fn derive(
    source_root: &Path,
    workflow_files: &[PathBuf],
    repository: RepositorySource,
) -> Result<(DerivedCredentials, BTreeSet<String>), ResolutionFailure> {
    let mut resolved = BTreeMap::new();
    let mut named = Vec::new();
    for workflow_file in workflow_files {
        let workflow = resolve_workflow_file(source_root, workflow_file)?;
        let path = workflow.source.workflow_path.clone();
        let integrations = declared_integrations(&workflow);
        let children = child_workflow_paths(&workflow);
        resolved.insert(path.clone(), workflow);
        let mut covers = BTreeSet::from([path.clone()]);
        for child in children {
            if resolved.contains_key(&child) {
                covers.insert(child);
                continue;
            }
            let child_workflow = resolve_workflow_file(source_root, &source_root.join(&child))?;
            covers.insert(child_workflow.source.workflow_path.clone());
            resolved.insert(child_workflow.source.workflow_path.clone(), child_workflow);
        }
        named.push(Named {
            path,
            integrations,
            covers,
        });
    }
    let repository = repository.read(source_root);

    let mut inference = Reading::default();
    for (path, workflow) in &resolved {
        inference.read_workflow(path, workflow);
    }
    inference.read_repository(&repository);

    // The report reads the declarations of a file, and of the repository, only where a named
    // file without the block covers them, and each declaring file's integrations beside them.
    let mut report = Reading::default();
    let inferred_files = named
        .iter()
        .filter(|named| !named.declares())
        .flat_map(|named| &named.covers)
        .collect::<BTreeSet<_>>();
    for (path, workflow) in &resolved {
        if inferred_files.contains(path) {
            report.read_workflow(path, workflow);
        }
    }
    if named.is_empty() || named.iter().any(|named| !named.declares()) {
        report.read_repository(&repository);
    }
    for named in &named {
        for provider in &named.integrations {
            report.add_origin(
                CredentialKind::of_integration(*provider),
                &named.path,
                OriginDeclaration::Integration,
                None,
                Some(provider.as_str()),
            );
        }
    }

    // Each declaring file is compared with a reading of its own files, by path then kind; a file
    // named twice is compared once.
    let differences = named.iter().any(Named::declares).then(|| {
        let mut differences = named
            .iter()
            .filter(|named| named.declares())
            .flat_map(|named| named.differences(&resolved, &repository))
            .collect::<Vec<_>>();
        differences
            .sort_by(|left, right| (&left.workflow, left.kind).cmp(&(&right.workflow, right.kind)));
        differences.dedup();
        differences
    });

    let named_paths = named
        .iter()
        .map(|named| named.path.as_str())
        .collect::<BTreeSet<_>>();
    let slack = named_paths
        .into_iter()
        .filter_map(|path| {
            let root = resolved[path].definition.root.as_ref()?;
            let block = root.slack.as_ref()?;
            let channel = block.channel.as_ref().map(|key| SlackChannelBinding {
                binding: key.clone(),
                // Tree validation checks the binding separately from file resolution.
                default: root
                    .bindings
                    .get(key)
                    .filter(|binding| binding.kind == BindingKind::SlackChannel)
                    .and_then(|binding| binding.default.as_ref())
                    .and_then(BindingValue::as_text)
                    .map(str::to_owned),
            });
            Some(SlackDeclaration {
                workflow: path.to_owned(),
                channel,
            })
        })
        .collect();

    let workflows = resolved.into_keys().collect::<Vec<_>>();
    let forwarded = std::mem::take(&mut inference.forwarded);
    Ok((
        DerivedCredentials {
            inferred: inference.finish(workflows.clone()),
            reported: report.finish(workflows),
            differences,
            slack,
        },
        forwarded,
    ))
}

/// The provider ids a file's `requires.integrations` names; the override of a stage file is
/// held in its root blocks as a root's declaration is.
fn declared_integrations(workflow: &ResolvedWorkflow) -> BTreeSet<IntegrationProvider> {
    workflow
        .definition
        .root
        .as_ref()
        .and_then(|root| root.requires.as_ref())
        .map(|requires| requires.integrations.keys().copied().collect())
        .unwrap_or_default()
}

fn child_workflow_paths(workflow: &ResolvedWorkflow) -> BTreeSet<String> {
    workflow
        .definition
        .steps
        .values()
        .filter_map(|step| match step {
            ValidatedStep::Workflow(step) => Some(step.workflow.clone()),
            ValidatedStep::Command(_) | ValidatedStep::Agent(_) => None,
        })
        .collect()
}

#[derive(Default)]
struct Reading {
    origins: BTreeMap<CredentialKind, BTreeSet<CredentialOrigin>>,
    unknown: BTreeSet<UnknownCredential>,
    /// Every name a file read forwards, a credential or not.
    forwarded: BTreeSet<String>,
}

impl Reading {
    fn read_workflow(&mut self, path: &str, workflow: &ResolvedWorkflow) {
        let definition = &workflow.definition;
        for (id, step) in &definition.steps {
            self.read_node(path, NodeKind::Step, id, step);
        }
        for (id, finalizer) in &definition.finalizers {
            self.read_node(path, NodeKind::Finalizer, id, &finalizer.body);
        }
        for (id, recovery) in &definition.recoveries {
            let Some(handler) = recovery
                .as_ref()
                .and_then(|recovery| recovery.handler.as_ref())
            else {
                continue;
            };
            let node = Node {
                kind: NodeKind::RecoveryHandler,
                id: id.clone(),
            };
            match handler {
                ValidatedRecoveryHandler::Command { .. } => {
                    self.add_unknown(path, UnknownDeclaration::Command, Some(node), None);
                }
                ValidatedRecoveryHandler::Agent {
                    profile, harness, ..
                } => self.read_agent(path, node, profile, harness),
            }
        }
        for name in definition.environment_passthrough() {
            self.forwarded.insert(name.to_owned());
            match classify_forwarded_variable(name) {
                ForwardedVariable::Ignored => {}
                ForwardedVariable::Unknown => self.add_unknown(
                    path,
                    UnknownDeclaration::ForwardedVariable,
                    None,
                    Some(name),
                ),
                ForwardedVariable::Calls(kind) => self.add_origin(
                    kind,
                    path,
                    OriginDeclaration::ForwardedVariable,
                    None,
                    Some(name),
                ),
            }
        }
        if let Some(root) = &definition.root {
            self.read_root_blocks(path, root);
        }
    }

    /// The root-only blocks, which only a tree's root file carries. Triggers add
    /// nothing: a trigger's source is a binding already read.
    fn read_root_blocks(&mut self, path: &str, root: &RootBlocks) {
        for (key, binding) in &root.bindings {
            let kind = match binding.kind {
                BindingKind::LinearTeam | BindingKind::LinearState => CredentialKind::Linear,
                BindingKind::GithubRepository => CredentialKind::Github,
                BindingKind::Connection => {
                    self.add_unknown(path, UnknownDeclaration::ConnectionBinding, None, Some(key));
                    continue;
                }
                // These bindings identify principals, workflow definitions or a Slack channel.
                BindingKind::Member
                | BindingKind::Members
                | BindingKind::Definition
                | BindingKind::SlackChannel => continue,
            };
            self.add_origin(kind, path, OriginDeclaration::Binding, None, Some(key));
        }
        if root.mirror.is_some() {
            self.add_origin(
                CredentialKind::Linear,
                path,
                OriginDeclaration::Mirror,
                None,
                None,
            );
        }
        for tool in root.requires.iter().flat_map(|requires| &requires.tools) {
            if let Some((_, kind)) = RECOGNITION
                .required_tools
                .iter()
                .find(|(required, _)| required == tool)
            {
                self.add_origin(
                    *kind,
                    path,
                    OriginDeclaration::RequiredTool,
                    None,
                    Some(tool),
                );
            }
        }
    }

    /// The repository's provider as `name`, the remote or the project, names it; no provider
    /// is an unknown repository.
    fn read_repository(&mut self, repository: &Repository) {
        match repository.kind {
            Some(kind) => {
                self.origins.entry(kind).or_default().insert(of_repository(
                    OriginDeclaration::Repository,
                    repository.name,
                ));
            }
            None => {
                self.unknown.insert(of_repository(
                    UnknownDeclaration::Repository,
                    repository.name,
                ));
            }
        }
    }

    fn read_node(&mut self, path: &str, kind: NodeKind, id: &str, step: &ValidatedStep) {
        let node = Node {
            kind,
            id: id.to_owned(),
        };
        match step {
            ValidatedStep::Command(_) => {
                self.add_unknown(path, UnknownDeclaration::Command, Some(node), None);
            }
            ValidatedStep::Agent(step) => {
                self.read_agent(path, node, step.agent.profile_name(), &step.agent.harness);
            }
            // The child file is read as its own workflow.
            ValidatedStep::Workflow(_) => {}
        }
    }

    fn read_agent(&mut self, path: &str, node: Node, profile: &str, harness: &ValidatedHarness) {
        self.add_unknown(path, UnknownDeclaration::Agent, Some(node.clone()), None);
        let kind = match harness {
            ValidatedHarness::ClaudeCode(_) => CredentialKind::ClaudeCode,
            ValidatedHarness::Codex(_) => CredentialKind::Codex,
            ValidatedHarness::Pi(_) => {
                self.add_unknown(path, UnknownDeclaration::PiHarness, Some(node), None);
                return;
            }
        };
        self.add_origin(
            kind,
            path,
            OriginDeclaration::AgentProfile,
            Some(node),
            Some(profile),
        );
    }

    fn add_origin(
        &mut self,
        kind: CredentialKind,
        workflow: &str,
        declaration: OriginDeclaration,
        node: Option<Node>,
        name: Option<&str>,
    ) {
        self.origins.entry(kind).or_default().insert(declaration_at(
            workflow,
            declaration,
            node,
            name,
        ));
    }

    fn add_unknown(
        &mut self,
        workflow: &str,
        declaration: UnknownDeclaration,
        node: Option<Node>,
        name: Option<&str>,
    ) {
        self.unknown
            .insert(declaration_at(workflow, declaration, node, name));
    }

    fn finish(self, workflows: Vec<String>) -> WorkflowCredentials {
        WorkflowCredentials {
            workflows,
            requirements: self
                .origins
                .into_iter()
                .map(|(kind, origins)| CredentialRequirement {
                    kind,
                    code: kind.offline_code(),
                    origins: in_report_order(origins),
                })
                .collect(),
            unknown: in_report_order(self.unknown),
        }
    }
}

fn declaration_at<K>(
    workflow: &str,
    declaration: K,
    node: Option<Node>,
    name: Option<&str>,
) -> Declaration<K> {
    Declaration {
        workflow: Some(workflow.to_owned()),
        declaration,
        node,
        name: name.map(str::to_owned),
    }
}

/// The remote whose host names the repository's provider.
const ORIGIN_REMOTE: &str = "origin";
/// The name of the repository's declaration when a project names its provider.
const PROJECT: &str = "project";

/// The kind a remote's host calls for, by the host alone; no host, or one of no known
/// provider, calls for none.
fn remote_host_kind(host: Option<&str>) -> Option<CredentialKind> {
    let host = host?;
    RECOGNITION
        .remote_hosts
        .iter()
        .find(|(known, _)| host.eq_ignore_ascii_case(known))
        .map(|(_, kind)| *kind)
}

/// A declaration of the source root's repository, which belongs to no workflow file.
fn of_repository<K>(declaration: K, name: &str) -> Declaration<K> {
    Declaration {
        workflow: None,
        declaration,
        node: None,
        name: Some(name.to_owned()),
    }
}

/// The declarations of each workflow file in sort order, then those of no workflow file.
fn in_report_order<K>(declarations: BTreeSet<Declaration<K>>) -> Vec<Declaration<K>> {
    let (mut in_files, of_report): (Vec<_>, Vec<_>) = declarations
        .into_iter()
        .partition(|declaration| declaration.workflow.is_some());
    in_files.extend(of_report);
    in_files
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use useful_execution::{
        CommandOutput, CommandProbeError, CommandRequest, CommandRunner, IntegrationProvider,
    };

    use super::super::git::{MAXIMUM_STDOUT_BYTES, SYSTEM_TIMEOUT};
    use super::{
        CredentialKind, CredentialRequirement, Declaration, DerivedCredentials, Difference,
        ForwardedVariable, IntegrationDifference, Node, NodeKind, OriginDeclaration, ReadinessCode,
        RepositorySource, SlackChannelBinding, SlackDeclaration, UnknownDeclaration,
        WorkflowCredentials, classify_forwarded_variable, read_workflow_credentials,
    };

    /// The parts of a probe request a test compares.
    #[derive(Debug, Eq, PartialEq)]
    struct ProbeRequest {
        program: PathBuf,
        args: Vec<String>,
        timeout: Duration,
        maximum_stdout_bytes: usize,
        clear_environment: bool,
        environment: usize,
        current_directory: Option<PathBuf>,
    }

    /// Answers every request with one result and records what it was asked to run.
    struct FakeGit {
        result: Result<CommandOutput, CommandProbeError>,
        requests: Mutex<Vec<ProbeRequest>>,
    }

    impl FakeGit {
        fn answering(result: Result<CommandOutput, CommandProbeError>) -> Arc<Self> {
            Arc::new(Self {
                result,
                requests: Mutex::new(Vec::new()),
            })
        }
    }

    impl CommandRunner for FakeGit {
        fn run(&self, command: CommandRequest<'_>) -> Result<CommandOutput, CommandProbeError> {
            self.requests.lock().unwrap().push(ProbeRequest {
                program: command.program.to_path_buf(),
                args: command.args.iter().map(|arg| (*arg).to_owned()).collect(),
                timeout: command.timeout,
                maximum_stdout_bytes: command.maximum_stdout_bytes,
                clear_environment: command.clear_environment,
                environment: command.environment.len(),
                current_directory: command.current_directory.map(Path::to_path_buf),
            });
            self.result.clone()
        }
    }

    /// A Git that is not installed: the repository is unknown.
    fn no_git() -> RepositorySource {
        RepositorySource::OriginRemote(FakeGit::answering(Err(CommandProbeError::CommandNotFound)))
    }

    fn printed(success: bool, stdout: &str, truncated: bool) -> CommandOutput {
        CommandOutput {
            success,
            stdout: stdout.as_bytes().to_vec(),
            truncated,
        }
    }

    const ROOT: &str = r#"schemaVersion: 1
requires:
  tools: [git, gh, glab, python3]
bindings:
  connection: {kind: connection}
  linearTeam: {kind: linear.team}
  done: {kind: linear.state, default: Done}
  repository: {kind: github.repository}
mirror:
  linear:
    issue: inputs.ticket
    onOutcome:
      succeeded: {state: $done}
environmentPassthrough: [LINEAR_API_KEY]
inputs:
  ticket:
    kind: text
steps:
  build:
    kind: cmd
    command:
      argv: ["./build"]
"#;

    const CHILD: &str = r#"schemaVersion: 1
environmentPassthrough: [OPENAI_API_KEY]
steps:
  build:
    kind: cmd
    command:
      argv: ["./build"]
"#;

    fn parent(environment: &str) -> String {
        format!(
            r#"schemaVersion: 1
environmentPassthrough: [{environment}]
steps:
  build:
    kind: workflow
    workflow: child.yaml
    on:
      succeeded: exit.succeeded
      failed: exit.failed
"#
        )
    }

    #[test]
    fn a_file_reached_from_two_named_files_is_read_once() {
        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path().canonicalize().unwrap();
        fs::write(root.join("first.yaml"), parent("LINEAR_API_KEY")).unwrap();
        fs::write(root.join("second.yaml"), parent("GITHUB_PUBLISH_TOKEN")).unwrap();
        fs::write(root.join("child.yaml"), CHILD).unwrap();

        let credentials = read_workflow_credentials(
            &root,
            &[
                root.join("first.yaml"),
                root.join("second.yaml"),
                root.join("child.yaml"),
            ],
            no_git(),
        )
        .unwrap()
        .reported;

        assert_eq!(
            credentials.workflows,
            ["child.yaml", "first.yaml", "second.yaml"]
        );
        let codex = credentials
            .requirements
            .iter()
            .filter(|requirement| requirement.kind == CredentialKind::Codex)
            .collect::<Vec<_>>();
        assert_eq!(codex.len(), 1);
        assert_eq!(codex[0].origins.len(), 1);
        assert_eq!(codex[0].origins[0].workflow.as_deref(), Some("child.yaml"));
        assert_eq!(
            credentials
                .unknown
                .iter()
                .filter(|entry| entry.workflow.as_deref() == Some("child.yaml"))
                .count(),
            1
        );
        assert_eq!(
            credentials
                .requirements
                .iter()
                .map(|requirement| requirement.kind)
                .collect::<Vec<_>>(),
            [
                CredentialKind::Github,
                CredentialKind::Linear,
                CredentialKind::Codex
            ]
        );
    }

    fn origin(
        declaration: OriginDeclaration,
        name: Option<&str>,
    ) -> Declaration<OriginDeclaration> {
        Declaration {
            workflow: Some("root.yaml".to_owned()),
            declaration,
            node: None,
            name: name.map(str::to_owned),
        }
    }

    #[test]
    fn a_root_workflow_calls_for_providers_by_bindings_mirror_and_tools() {
        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path().canonicalize().unwrap();
        fs::write(root.join("root.yaml"), ROOT).unwrap();

        let credentials = read_workflow_credentials(&root, &[root.join("root.yaml")], no_git())
            .unwrap()
            .reported;

        let requirements = credentials
            .requirements
            .iter()
            .map(|requirement| (requirement.kind, requirement.origins.clone()))
            .collect::<Vec<_>>();
        assert_eq!(
            requirements,
            [
                (
                    CredentialKind::Github,
                    vec![
                        origin(OriginDeclaration::Binding, Some("repository")),
                        origin(OriginDeclaration::RequiredTool, Some("gh")),
                    ]
                ),
                (
                    CredentialKind::Gitlab,
                    vec![origin(OriginDeclaration::RequiredTool, Some("glab"))]
                ),
                (
                    CredentialKind::Linear,
                    vec![
                        origin(OriginDeclaration::ForwardedVariable, Some("LINEAR_API_KEY")),
                        origin(OriginDeclaration::Binding, Some("done")),
                        origin(OriginDeclaration::Binding, Some("linearTeam")),
                        origin(OriginDeclaration::Mirror, None),
                    ]
                ),
            ]
        );
        let unknown = credentials
            .unknown
            .iter()
            .map(|entry| (entry.declaration, entry.name.as_deref()))
            .collect::<Vec<_>>();
        assert_eq!(
            unknown,
            [
                (UnknownDeclaration::Command, None),
                (UnknownDeclaration::ConnectionBinding, Some("connection")),
                (UnknownDeclaration::Repository, Some("origin")),
            ]
        );
    }

    const COMMAND_ONLY: &str = r#"schemaVersion: 1
steps:
  build:
    kind: cmd
    command:
      argv: ["./build"]
"#;

    fn repository<K>(declaration: K) -> Declaration<K> {
        Declaration {
            workflow: None,
            declaration,
            node: None,
            name: Some("origin".to_owned()),
        }
    }

    #[test]
    fn the_origin_remote_names_the_repository_provider_by_host_alone() {
        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path().canonicalize().unwrap();
        fs::write(root.join("main.yaml"), COMMAND_ONLY).unwrap();
        let secret_address = "https://user:synthetic-secret@github.com/o/r.git";

        for (address, result, provider) in [
            (
                "https://github.com/o/r.git",
                Ok(printed(true, "https://github.com/o/r.git\n", false)),
                Some(CredentialKind::Github),
            ),
            (
                "git@github.com:o/r.git",
                Ok(printed(true, "git@github.com:o/r.git\n", false)),
                Some(CredentialKind::Github),
            ),
            (
                "ssh://git@github.com/o/r",
                Ok(printed(true, "ssh://git@github.com/o/r\n", false)),
                Some(CredentialKind::Github),
            ),
            (
                secret_address,
                Ok(printed(true, &format!("{secret_address}\n"), false)),
                Some(CredentialKind::Github),
            ),
            (
                "https://gitlab.com/g/p.git",
                Ok(printed(true, "https://GitLab.com/g/p.git\n", false)),
                Some(CredentialKind::Gitlab),
            ),
            (
                "https://git.example.test/o/r.git",
                Ok(printed(true, "https://git.example.test/o/r.git\n", false)),
                None,
            ),
            (
                secret_address,
                Ok(printed(false, &format!("{secret_address}\n"), false)),
                None,
            ),
            (
                secret_address,
                Err(CommandProbeError::CommandNotFound),
                None,
            ),
            (secret_address, Err(CommandProbeError::Timeout), None),
            (
                secret_address,
                Ok(printed(true, secret_address, true)),
                None,
            ),
        ] {
            let git = FakeGit::answering(result);

            let credentials = read_workflow_credentials(
                &root,
                &[root.join("main.yaml")],
                RepositorySource::OriginRemote(git.clone()),
            )
            .unwrap()
            .reported;

            assert_eq!(
                *git.requests.lock().unwrap(),
                [ProbeRequest {
                    program: PathBuf::from("git"),
                    args: vec![
                        "remote".to_owned(),
                        "get-url".to_owned(),
                        "origin".to_owned()
                    ],
                    timeout: SYSTEM_TIMEOUT,
                    maximum_stdout_bytes: MAXIMUM_STDOUT_BYTES,
                    clear_environment: false,
                    environment: 0,
                    current_directory: Some(root.clone()),
                }],
                "{address}"
            );
            let requirements = credentials
                .requirements
                .iter()
                .map(|requirement| (requirement.kind, requirement.origins.clone()))
                .collect::<Vec<_>>();
            let repository_unknown = credentials
                .unknown
                .iter()
                .filter(|entry| entry.declaration == UnknownDeclaration::Repository)
                .cloned()
                .collect::<Vec<_>>();
            match provider {
                Some(kind) => {
                    assert_eq!(
                        requirements,
                        [(kind, vec![repository(OriginDeclaration::Repository)])],
                        "{address}"
                    );
                    assert!(repository_unknown.is_empty(), "{address}");
                }
                None => {
                    assert!(requirements.is_empty(), "{address}");
                    assert_eq!(
                        repository_unknown,
                        [repository(UnknownDeclaration::Repository)],
                        "{address}"
                    );
                    // Entries of no workflow file follow the per-file entries.
                    assert_eq!(
                        credentials.unknown.last(),
                        Some(&repository(UnknownDeclaration::Repository))
                    );
                }
            }
            let debug = format!("{credentials:?}");
            assert!(!debug.contains("synthetic-secret"), "{debug}");
            assert!(!debug.contains(address), "{debug}");
            assert!(!debug.contains("/o/r"), "{debug}");
        }
    }

    /// The files at their source-root-relative paths, derived with `named` given as `--workflow`.
    fn derive_files(files: &[(&str, &str)], named: &[&str]) -> DerivedCredentials {
        derive_files_from(files, named, no_git())
    }

    /// As `derive_files`, with the repository's provider read from `repository`.
    fn derive_files_from(
        files: &[(&str, &str)],
        named: &[&str],
        repository: RepositorySource,
    ) -> DerivedCredentials {
        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path().canonicalize().unwrap();
        for &(path, contents) in files {
            fs::write(root.join(path), contents).unwrap();
        }
        let named = named.iter().map(|path| root.join(path)).collect::<Vec<_>>();
        read_workflow_credentials(&root, &named, repository).unwrap()
    }

    const INTEGRATIONS: &str =
        "  integrations:\n    linear: {}\n    gitlab.com: {}\n    claude_code: {}\n";

    /// A root that declares Linear, GitLab.com and Claude Code, and whose other declarations call
    /// for GitHub and Linear and list a connection binding, a forwarded variable of no known kind
    /// and, through `child.yaml`, Codex and a command step.
    fn declaring() -> String {
        format!(
            r#"schemaVersion: 1
requires:
  tools: [git, gh]
{INTEGRATIONS}bindings:
  connection: {{kind: connection}}
environmentPassthrough: [LINEAR_API_KEY, BUILDKITE_API_TOKEN]
steps:
  build:
    kind: workflow
    workflow: child.yaml
    on:
      succeeded: exit.succeeded
      failed: exit.failed
"#
        )
    }

    const PLAIN: &str = r#"schemaVersion: 1
environmentPassthrough: [LINEAR_API_KEY]
steps:
  build:
    kind: cmd
    command:
      argv: ["./build"]
"#;

    #[test]
    fn reports_named_slack_declarations_beside_credentials_and_differences() {
        const HOOK: &str = "  onStep:\n    build:\n      started: {message: Build started}\n";
        let workflow = with_override(PLAIN);
        let with_default = format!(
            r##"{workflow}bindings:
  runsChannel: {{kind: slack.channel, default: "#runs"}}
slack:
  channel: $runsChannel
{HOOK}"##
        );
        let without_default = with_default.replace(r##", default: "#runs""##, "");
        let hooks_only = format!("{workflow}slack:\n{HOOK}");
        let files = [
            ("with-default.yaml", with_default.as_str()),
            ("without-default.yaml", without_default.as_str()),
            ("hooks-only.yaml", hooks_only.as_str()),
            ("without-slack.yaml", workflow.as_str()),
        ];
        let named = [
            "without-slack.yaml",
            "with-default.yaml",
            "without-default.yaml",
            "hooks-only.yaml",
            "with-default.yaml",
        ];

        let derived = derive_files(&files, &named);

        assert_eq!(
            derived.slack,
            [
                SlackDeclaration {
                    workflow: "hooks-only.yaml".to_owned(),
                    channel: None,
                },
                SlackDeclaration {
                    workflow: "with-default.yaml".to_owned(),
                    channel: Some(SlackChannelBinding {
                        binding: "runsChannel".to_owned(),
                        default: Some("#runs".to_owned()),
                    }),
                },
                SlackDeclaration {
                    workflow: "without-default.yaml".to_owned(),
                    channel: Some(SlackChannelBinding {
                        binding: "runsChannel".to_owned(),
                        default: None,
                    }),
                },
            ]
        );
        let baseline = derive_files(&files.map(|(path, _)| (path, workflow.as_str())), &named);
        assert_eq!(derived.inferred, baseline.inferred);
        assert_eq!(derived.reported, baseline.reported);
        assert_eq!(derived.differences, baseline.differences);
    }

    #[test]
    fn a_slack_reference_only_reports_a_default_from_a_channel_binding() {
        let missing_binding = format!("{PLAIN}slack:\n  channel: $runsChannel\n");
        let other_kind = format!(
            "{missing_binding}bindings:\n  runsChannel: {{kind: definition, default: another-workflow}}\n"
        );
        for workflow in [&missing_binding, &other_kind] {
            let derived = derive_files(&[("workflow.yaml", workflow)], &["workflow.yaml"]);

            assert_eq!(
                derived.slack,
                [SlackDeclaration {
                    workflow: "workflow.yaml".to_owned(),
                    channel: Some(SlackChannelBinding {
                        binding: "runsChannel".to_owned(),
                        default: None,
                    }),
                }]
            );
        }
    }

    /// `workflow` with a stage file's override declaring Codex.
    fn with_override(workflow: &str) -> String {
        workflow.replacen(
            "schemaVersion: 1\n",
            "schemaVersion: 1\nrequires:\n  integrations:\n    codex: {}\n",
            1,
        )
    }

    fn integration(workflow: &str, provider: &str) -> Declaration<OriginDeclaration> {
        Declaration {
            workflow: Some(workflow.to_owned()),
            declaration: OriginDeclaration::Integration,
            node: None,
            name: Some(provider.to_owned()),
        }
    }

    fn kinds_and_origins(
        credentials: &WorkflowCredentials,
    ) -> Vec<(CredentialKind, Vec<Declaration<OriginDeclaration>>)> {
        credentials
            .requirements
            .iter()
            .map(|requirement| (requirement.kind, requirement.origins.clone()))
            .collect()
    }

    #[test]
    fn a_declaring_workflow_is_reported_by_its_integrations_beside_the_inference() {
        let declaring = declaring();

        let derived = derive_files(
            &[("declaring.yaml", &declaring), ("child.yaml", CHILD)],
            &["declaring.yaml"],
        );

        assert_eq!(
            kinds_and_origins(&derived.reported),
            [
                (
                    CredentialKind::Gitlab,
                    vec![integration("declaring.yaml", "gitlab.com")]
                ),
                (
                    CredentialKind::Linear,
                    vec![integration("declaring.yaml", "linear")]
                ),
                (
                    CredentialKind::ClaudeCode,
                    vec![integration("declaring.yaml", "claude_code")]
                ),
            ]
        );
        // Git is absent, yet the repository is not unknown either.
        assert!(
            derived.reported.unknown.is_empty(),
            "{:?}",
            derived.reported.unknown
        );
        assert_eq!(derived.reported.workflows, ["child.yaml", "declaring.yaml"]);
        let undeclared = derive_files(
            &[
                ("declaring.yaml", &declaring.replace(INTEGRATIONS, "")),
                ("child.yaml", CHILD),
            ],
            &["declaring.yaml"],
        );
        assert_eq!(undeclared.inferred, undeclared.reported);
        assert_eq!(derived.inferred, undeclared.reported);
    }

    #[test]
    fn a_workflow_without_the_block_keeps_its_inferred_origins_and_unknown_entries() {
        let derived = derive_files(
            &[
                ("declaring.yaml", &declaring()),
                ("child.yaml", CHILD),
                ("plain.yaml", PLAIN),
            ],
            &["declaring.yaml", "plain.yaml"],
        );

        let linear = derived
            .reported
            .requirements
            .iter()
            .filter(|requirement| requirement.kind == CredentialKind::Linear)
            .map(|requirement| requirement.origins.clone())
            .collect::<Vec<_>>();
        assert_eq!(
            linear,
            [vec![
                integration("declaring.yaml", "linear"),
                Declaration {
                    workflow: Some("plain.yaml".to_owned()),
                    declaration: OriginDeclaration::ForwardedVariable,
                    node: None,
                    name: Some("LINEAR_API_KEY".to_owned()),
                },
            ]]
        );
        assert_eq!(
            derived.reported.unknown,
            [
                Declaration {
                    workflow: Some("plain.yaml".to_owned()),
                    declaration: UnknownDeclaration::Command,
                    node: Some(Node {
                        kind: NodeKind::Step,
                        id: "build".to_owned(),
                    }),
                    name: None,
                },
                repository(UnknownDeclaration::Repository),
            ]
        );
        assert!(
            derived
                .reported
                .requirements
                .iter()
                .all(|requirement| requirement.kind != CredentialKind::Codex),
            "{:?}",
            derived.reported.requirements
        );
    }

    #[test]
    fn a_named_stage_file_is_reported_by_its_override() {
        let derived = derive_files(
            &[("stage.yaml", &with_override(COMMAND_ONLY))],
            &["stage.yaml"],
        );

        assert_eq!(
            kinds_and_origins(&derived.reported),
            [(
                CredentialKind::Codex,
                vec![integration("stage.yaml", "codex")]
            )]
        );
        assert!(
            derived.reported.unknown.is_empty(),
            "{:?}",
            derived.reported.unknown
        );
    }

    #[test]
    fn the_override_of_a_file_a_workflow_step_names_is_not_read() {
        let parent = parent("LINEAR_API_KEY");

        let derived = derive_files(
            &[
                ("parent.yaml", &parent),
                ("child.yaml", &with_override(CHILD)),
            ],
            &["parent.yaml"],
        );

        let without = derive_files(
            &[("parent.yaml", &parent), ("child.yaml", CHILD)],
            &["parent.yaml"],
        );
        assert_eq!(derived, without);
        assert_eq!(derived.reported, derived.inferred);
    }

    /// A Git whose `origin` remote is at `github.com`.
    fn github_origin() -> RepositorySource {
        RepositorySource::OriginRemote(FakeGit::answering(Ok(printed(
            true,
            "https://github.com/o/r.git\n",
            false,
        ))))
    }

    /// A root declaring `integrations` whose `requires.tools` lists `gh` and which forwards
    /// `LINEAR_API_KEY`.
    fn declaring_tools(integrations: &[&str]) -> String {
        let mut declared =
            "schemaVersion: 1\nrequires:\n  tools: [gh]\n  integrations:\n".to_owned();
        for integration in integrations {
            declared.push_str(&format!("    {integration}: {{}}\n"));
        }
        declared.push_str(PLAIN.trim_start_matches("schemaVersion: 1\n"));
        declared
    }

    #[test]
    fn a_declaring_workflow_differs_where_its_integrations_and_the_inference_disagree() {
        let derived = derive_files_from(
            &[("main.yaml", &declaring_tools(&["linear", "codex"]))],
            &["main.yaml"],
            github_origin(),
        );

        assert_eq!(
            derived.differences,
            Some(vec![
                IntegrationDifference {
                    difference: Difference::InferredNotDeclared,
                    workflow: "main.yaml".to_owned(),
                    kind: CredentialKind::Github,
                    integration: IntegrationProvider::Github,
                    origins: vec![
                        Declaration {
                            workflow: Some("main.yaml".to_owned()),
                            declaration: OriginDeclaration::RequiredTool,
                            node: None,
                            name: Some("gh".to_owned()),
                        },
                        repository(OriginDeclaration::Repository),
                    ],
                },
                IntegrationDifference {
                    difference: Difference::DeclaredNotInferred,
                    workflow: "main.yaml".to_owned(),
                    kind: CredentialKind::Codex,
                    integration: IntegrationProvider::Codex,
                    origins: Vec::new(),
                },
            ])
        );
    }

    #[test]
    fn a_declaration_that_agrees_differs_in_nothing_and_no_declaration_is_not_compared() {
        let agreeing = declaring_tools(&["linear", "github"]);

        let agrees =
            derive_files_from(&[("main.yaml", &agreeing)], &["main.yaml"], github_origin());
        let undeclared =
            derive_files_from(&[("main.yaml", PLAIN)], &["main.yaml"], github_origin());
        // A plain file's kinds are not compared with another file's declaration.
        let beside = derive_files_from(
            &[
                ("main.yaml", &agreeing),
                (
                    "plain.yaml",
                    &PLAIN.replace("LINEAR_API_KEY", "GITLAB_TOKEN"),
                ),
            ],
            &["main.yaml", "plain.yaml"],
            github_origin(),
        );

        assert_eq!(agrees.differences, Some(Vec::new()));
        assert_eq!(undeclared.differences, None);
        assert_eq!(beside.differences, Some(Vec::new()));
    }

    #[test]
    fn a_declared_token_service_is_an_unverified_requirement_nothing_infers() {
        let declaring = PLAIN.replacen(
            "schemaVersion: 1\n",
            "schemaVersion: 1\nrequires:\n  integrations:\n    linear: {}\n    buildkite: {}\n    mergify: {}\n",
            1,
        );

        let derived = derive_files(&[("main.yaml", &declaring)], &["main.yaml"]);

        assert_eq!(
            kinds_and_origins(&derived.reported),
            [
                (
                    CredentialKind::Linear,
                    vec![integration("main.yaml", "linear")]
                ),
                (
                    CredentialKind::Mergify,
                    vec![integration("main.yaml", "mergify")]
                ),
                (
                    CredentialKind::Buildkite,
                    vec![integration("main.yaml", "buildkite")]
                ),
            ]
        );
        for requirement in &derived.reported.requirements[1..] {
            assert_eq!(requirement.code, ReadinessCode::RunnerUnverified);
            assert_eq!(requirement.state(), "unverified");
            assert_eq!(requirement.cloud(), None);
            assert!(!requirement.fails());
        }
        // The forwarded `LINEAR_API_KEY` agrees with `linear`, and nothing calls for either
        // token service, yet neither is a difference.
        assert_eq!(derived.differences, Some(Vec::new()));
        assert!(
            !derived
                .inferred
                .requirements
                .iter()
                .any(|requirement| requirement.kind.is_token_service()),
            "{:?}",
            derived.inferred.requirements
        );

        let forwarding = PLAIN.replace("LINEAR_API_KEY", "MERGIFY_TOKEN, BUILDKITE_API_TOKEN");
        let derived = derive_files(&[("main.yaml", &forwarding)], &["main.yaml"]);
        assert!(
            !derived
                .reported
                .requirements
                .iter()
                .any(|requirement| requirement.kind.is_token_service()),
            "{:?}",
            derived.reported.requirements
        );
        let forwarded = derived
            .reported
            .unknown
            .iter()
            .filter(|unknown| unknown.declaration == UnknownDeclaration::ForwardedVariable)
            .map(|unknown| unknown.name.as_deref())
            .collect::<Vec<_>>();
        assert_eq!(
            forwarded,
            [Some("BUILDKITE_API_TOKEN"), Some("MERGIFY_TOKEN")]
        );

        for (kind, variable) in [
            (CredentialKind::Mergify, "MERGIFY_TOKEN"),
            (CredentialKind::Buildkite, "BUILDKITE_API_TOKEN"),
        ] {
            let requirement = CredentialRequirement {
                kind,
                code: ReadinessCode::RunnerUnverified,
                origins: Vec::new(),
            };
            let id = kind.as_str();
            for (organization, org_option) in [(Some("acme"), " --org acme"), (None, "")] {
                let next_action = requirement.next_action(organization, None);
                assert!(next_action.contains(variable), "{next_action}");
                for command in [
                    format!("useful account credential connect {id} "),
                    format!("useful account credential authorize {id} --runner RUNNER --yes"),
                    format!("useful org credential connect {id}{org_option} "),
                    format!(
                        "useful org credential authorize {id} --runner RUNNER{org_option} --yes"
                    ),
                ] {
                    assert!(next_action.contains(&command), "{command}: {next_action}");
                }
            }
        }
    }

    #[test]
    fn a_coding_agents_next_action_names_the_grant_commands() {
        for kind in [CredentialKind::ClaudeCode, CredentialKind::Codex] {
            let next_action = CredentialRequirement {
                kind,
                code: ReadinessCode::RunnerUnverified,
                origins: Vec::new(),
            }
            .next_action(Some("acme"), None);
            assert!(
                next_action.contains(&format!(
                    "useful account credential connect {}",
                    kind.as_str()
                )),
                "{next_action}"
            );
            assert!(
                next_action.contains("useful account credential authorize"),
                "{next_action}"
            );
            assert!(!next_action.contains("useful grant"), "{next_action}");
        }
    }

    #[test]
    fn a_coding_agents_next_action_names_its_key_service() {
        for (kind, service) in [
            (CredentialKind::ClaudeCode, "anthropic"),
            (CredentialKind::Codex, "openai"),
        ] {
            let next_action = CredentialRequirement {
                kind,
                code: ReadinessCode::RunnerUnverified,
                origins: Vec::new(),
            }
            .next_action(Some("acme"), None);
            let command = format!("useful account credential connect {service}");
            assert!(next_action.contains(&command), "{next_action}");
        }
    }

    // A second named workflow that only runs the agent gets no key, so it undoes the first's
    // declaration.
    #[test]
    fn a_requirement_is_declared_only_when_every_workflow_calling_for_it_declares_it() {
        let inferred = Declaration {
            workflow: Some("other.yaml".to_owned()),
            declaration: OriginDeclaration::AgentProfile,
            node: None,
            name: Some("writing".to_owned()),
        };
        let declaring = integration("main.yaml", "claude_code");
        for (origins, declared) in [
            (vec![declaring.clone()], true),
            (vec![declaring, inferred.clone()], false),
            (vec![inferred], false),
        ] {
            let requirement = CredentialRequirement {
                kind: CredentialKind::ClaudeCode,
                code: ReadinessCode::RunnerUnverified,
                origins,
            };
            assert_eq!(requirement.declared(), declared, "{requirement:?}");
        }
    }

    #[test]
    fn inactive_integrations_and_other_credential_problems_need_attention() {
        for (code, label) in [
            (ReadinessCode::IntegrationInactive, "integration_inactive"),
            (ReadinessCode::CredentialExpired, "credential_expired"),
            (ReadinessCode::ScopeMissing, "scope_missing"),
            (
                ReadinessCode::RepositoryUnavailable,
                "repository_unavailable",
            ),
        ] {
            assert_eq!(code.state(), "needs_attention", "{code:?}");
            assert_eq!(code.as_str(), label);
            assert!(code.fails(), "{code:?}");
        }
    }

    #[test]
    fn a_github_next_action_names_the_integration_commands() {
        let github = |code| CredentialRequirement {
            kind: CredentialKind::Github,
            code,
            origins: Vec::new(),
        };
        for code in [
            ReadinessCode::NotConnected,
            ReadinessCode::IntegrationInactive,
        ] {
            let next_action = github(code).next_action(Some("acme"), None);
            assert!(
                next_action.contains("useful org credential connect github --org acme"),
                "{next_action}"
            );
        }
        for (project, named) in [(Some("prj_1"), "prj_1"), (None, "PROJECT")] {
            let next_action =
                github(ReadinessCode::RunnerUnverified).next_action(Some("acme"), project);
            assert!(
                next_action.contains(&format!(
                    "useful org credential authorize github --runner RUNNER --project {named} --org acme --yes"
                )),
                "{next_action}"
            );
        }
        // A ready GitLab or Linear connection names no authorization.
        for kind in [CredentialKind::Gitlab, CredentialKind::Linear] {
            let next_action = CredentialRequirement {
                kind,
                code: ReadinessCode::RunnerUnverified,
                origins: Vec::new(),
            }
            .next_action(Some("acme"), None);
            assert!(!next_action.contains("authorize"), "{next_action}");
        }
    }

    #[test]
    fn forwarded_variables_read_by_the_recognition_table() {
        for (name, reading) in [
            (
                "GITHUB_PUBLISH_TOKEN_FILE",
                ForwardedVariable::Calls(CredentialKind::Github),
            ),
            (
                "gh_api_token",
                ForwardedVariable::Calls(CredentialKind::Github),
            ),
            ("GH_TOKEN", ForwardedVariable::Calls(CredentialKind::Github)),
            (
                "GH_TOKEN_FILE",
                ForwardedVariable::Calls(CredentialKind::Github),
            ),
            (
                "GITLAB_TOKEN",
                ForwardedVariable::Calls(CredentialKind::Gitlab),
            ),
            (
                "GITLAB_TOKEN_FILE",
                ForwardedVariable::Calls(CredentialKind::Gitlab),
            ),
            (
                "LINEAR_API_KEY",
                ForwardedVariable::Calls(CredentialKind::Linear),
            ),
            (
                "USEFUL_LINEAR_ACCESS_TOKEN",
                ForwardedVariable::Calls(CredentialKind::Linear),
            ),
            (
                "USEFUL_LINEAR_ACCESS_TOKEN_FILE",
                ForwardedVariable::Calls(CredentialKind::Linear),
            ),
            (
                "ANTHROPIC_API_KEY",
                ForwardedVariable::Calls(CredentialKind::ClaudeCode),
            ),
            (
                "CLAUDE_CONFIG_DIR",
                ForwardedVariable::Calls(CredentialKind::ClaudeCode),
            ),
            (
                "OPENAI_API_KEY",
                ForwardedVariable::Calls(CredentialKind::Codex),
            ),
            (
                "CODEX_HOME",
                ForwardedVariable::Calls(CredentialKind::Codex),
            ),
            ("BUILDKITE_API_TOKEN", ForwardedVariable::Unknown),
            ("MERGIFY_TOKEN", ForwardedVariable::Unknown),
            ("LINEAR_PROXY_URL", ForwardedVariable::Ignored),
            ("PI_CODING_AGENT_DIR", ForwardedVariable::Ignored),
            ("CARGO_TARGET_DIR", ForwardedVariable::Ignored),
            ("KEYBOARD_LAYOUT", ForwardedVariable::Ignored),
        ] {
            assert_eq!(classify_forwarded_variable(name), reading, "{name}");
        }
    }
}
