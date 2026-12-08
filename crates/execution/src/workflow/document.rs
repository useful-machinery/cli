use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use serde_json::Value;

use super::admission::{
    CLAUDE_CODE_API_KEY_VARIABLE, CLAUDE_CODE_LOGIN_VARIABLE, CLAUDE_CODE_OAUTH_TOKEN_VARIABLE,
    CODEX_LOGIN_VARIABLE,
};
use super::condition::TerminalDisposition;
use super::mirror::MirrorBlock;
use super::runner_loss::RunnerLoss;
use super::slack::SlackBlock;
use super::validated::{ValidatedHarness, WorkflowValueType};

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct WorkflowDocument {
    pub(crate) schema_version: u8,
    pub(crate) description: Option<String>,
    pub(crate) environment_passthrough: BTreeSet<String>,
    pub(crate) inputs: BTreeMap<String, InputDeclaration>,
    pub(crate) agent_profiles: BTreeMap<String, AgentProfile>,
    pub(crate) steps: BTreeMap<String, StepDefinition>,
    pub(crate) step_order: Vec<String>,
    pub(crate) finalizers: BTreeMap<String, FinalizerDefinition>,
    pub(crate) finalizer_order: Vec<String>,
    pub(crate) exports: BTreeMap<String, ExportDefinition>,
    /// The declared outcome names; empty when the workflow declares none.
    pub(crate) outcomes: Vec<String>,
    pub(crate) outcome: Option<OutcomeDeclaration>,
    pub(crate) name: Option<String>,
    pub(crate) version: Option<String>,
    /// The root input whose value is a run's subject.
    pub(crate) subject: Option<String>,
    pub(crate) root: Option<RootBlocks>,
    /// The outputs of each `workflow` step, derived from its child's summary when the
    /// document is validated; decoding leaves it empty.
    pub(crate) derived_outputs: BTreeMap<String, BTreeMap<String, Output>>,
}

/// The root-only blocks of a workflow file.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct RootBlocks {
    pub programs: Vec<String>,
    pub exclude: Vec<String>,
    pub requires: Option<RootRequires>,
    pub bindings: BTreeMap<String, Binding>,
    pub triggers: BTreeMap<String, Trigger>,
    pub mirror: Option<MirrorBlock>,
    pub slack: Option<SlackBlock>,
    pub runner_loss: Option<RunnerLoss>,
}

impl RootBlocks {
    /// The blocks a workflow file other than a tree's root may not carry: all of these but
    /// a `requires` that holds neither `tools`, `check` nor GitHub repositories, which such a
    /// file may carry to override its parent's integration and secret requirements. Host
    /// tools, a host check and GitHub repositories can only be declared at the root.
    pub(crate) fn without_override(&self) -> Self {
        let mut blocks = self.clone();
        if blocks.requires.as_ref().is_some_and(|requires| {
            requires.tools.is_empty()
                && requires.check.is_none()
                && requires.github_repositories().is_empty()
        }) {
            blocks.requires = None;
        }
        blocks
    }
}

/// The `requires` block: the tools admission probes, the check the host condition runs,
/// and the integrations and secrets the workflow declares, with their credential sides.
/// Admission probes `tools` and keeps each effective integration's environment
/// names for every step. The step credential resolver receives the effective sides.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct RootRequires {
    pub tools: Vec<String>,
    /// The argv of `requires.check`, which only the host condition runs; `None` when
    /// not written.
    pub check: Option<Vec<String>>,
    /// The block's `as`, the default for every integration and secret; `None` when not written.
    pub acting_as: Option<IntegrationAs>,
    /// The declared integrations by provider id; empty when the block names none.
    pub integrations: BTreeMap<IntegrationProvider, Integration>,
    /// Each declared secret key and its own `as`, if written.
    pub secrets: BTreeMap<String, Option<IntegrationAs>>,
}

impl RootRequires {
    pub(crate) fn github_repositories(&self) -> &[String] {
        self.integrations
            .get(&IntegrationProvider::Github)
            .map(|integration| integration.repositories.as_slice())
            .unwrap_or_default()
    }
}

/// A provider id of `requires.integrations`. A map keyed by these iterates in bytewise
/// order of the ids.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum IntegrationProvider {
    ClaudeCode,
    Codex,
    Github,
    GitlabCom,
    Linear,
    Listed(ProviderTableId),
}

/// A provider table id without a named variant in this release.
#[derive(Clone, Copy, Eq, Hash, PartialEq)]
pub struct ProviderTableId {
    bytes: [u8; Self::MAX_LEN],
    len: u8,
}

impl ProviderTableId {
    const MAX_LEN: usize = 63;

    fn as_str(&self) -> &str {
        // The parser only copies validated ASCII ids into this buffer.
        std::str::from_utf8(&self.bytes[..usize::from(self.len)]).unwrap_or_default()
    }
}

impl fmt::Debug for ProviderTableId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.as_str().fmt(f)
    }
}

impl IntegrationProvider {
    /// Parse a named provider or an id with the provider table's syntax.
    pub fn parse(id: &str) -> Option<Self> {
        if let Some(provider) = Self::ALL
            .into_iter()
            .find(|provider| provider.as_str() == id)
        {
            return Some(provider);
        }
        let mut chars = id.bytes();
        if !chars.next().is_some_and(|first| first.is_ascii_lowercase())
            || id.len() > ProviderTableId::MAX_LEN
            || !chars.all(|byte| {
                byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'.' || byte == b'-'
            })
        {
            return None;
        }
        let len = u8::try_from(id.len()).ok()?;
        let mut bytes = [0; ProviderTableId::MAX_LEN];
        bytes[..id.len()].copy_from_slice(id.as_bytes());
        Some(Self::Listed(ProviderTableId { bytes, len }))
    }

    pub fn as_str(&self) -> &str {
        match self {
            Self::ClaudeCode => "claude_code",
            Self::Codex => "codex",
            Self::Github => "github",
            Self::GitlabCom => "gitlab.com",
            Self::Linear => "linear",
            Self::Listed(id) => id.as_str(),
        }
    }

    pub(super) const ALL: [Self; 5] = [
        Self::ClaudeCode,
        Self::Codex,
        Self::Github,
        Self::GitlabCom,
        Self::Linear,
    ];

    /// The environment names a run delivers to every step for a declared integration: the
    /// token and its file a runner offers an OAuth provider's grant token under, the
    /// names a runner offers a coding agent's sign-in or key under. None is a name admission
    /// strips as runner-private.
    pub fn environment_names(self) -> &'static [&'static str] {
        match self {
            Self::ClaudeCode => CLAUDE_CODE_CREDENTIAL_NAMES.split_at(3).0,
            Self::Codex => &[CODEX_LOGIN_VARIABLE],
            Self::Github => &["GH_TOKEN", "GH_TOKEN_FILE"],
            Self::GitlabCom => &["GITLAB_TOKEN", "GITLAB_TOKEN_FILE"],
            Self::Linear => &[
                "USEFUL_LINEAR_ACCESS_TOKEN",
                "USEFUL_LINEAR_ACCESS_TOKEN_FILE",
            ],
            Self::Listed(_) => &[],
        }
    }

    /// The names a step asks its credential resolver for, which then reach the step only
    /// from the resolver's answer: the provider's environment names and, for Claude Code,
    /// its cloud provider selectors. A declaration delivers no selector from the launching
    /// environment, so without a resolver one reaches a step only by `environmentPassthrough`.
    pub fn step_credential_names(self) -> &'static [&'static str] {
        match self {
            Self::ClaudeCode => CLAUDE_CODE_CREDENTIAL_NAMES,
            _ => self.environment_names(),
        }
    }
}

impl Ord for IntegrationProvider {
    fn cmp(&self, other: &Self) -> Ordering {
        self.as_str().cmp(other.as_str())
    }
}

impl PartialOrd for IntegrationProvider {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Serialize for IntegrationProvider {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for IntegrationProvider {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let id = String::deserialize(deserializer)?;
        Self::parse(&id).ok_or_else(|| {
            de::Error::invalid_value(de::Unexpected::Str(&id), &"an integration provider id")
        })
    }
}

const BEDROCK_SELECTOR: &str = "CLAUDE_CODE_USE_BEDROCK";
const MANTLE_SELECTOR: &str = "CLAUDE_CODE_USE_MANTLE";
const VERTEX_SELECTOR: &str = "CLAUDE_CODE_USE_VERTEX";
const FOUNDRY_SELECTOR: &str = "CLAUDE_CODE_USE_FOUNDRY";

const CLAUDE_CODE_CREDENTIAL_NAMES: &[&str] = &[
    CLAUDE_CODE_LOGIN_VARIABLE,
    CLAUDE_CODE_OAUTH_TOKEN_VARIABLE,
    CLAUDE_CODE_API_KEY_VARIABLE,
    BEDROCK_SELECTOR,
    MANTLE_SELECTOR,
    VERTEX_SELECTOR,
    FOUNDRY_SELECTOR,
    "CLAUDE_CODE_USE_ANTHROPIC_AWS",
    "CLAUDE_CODE_USE_ANTHROPIC_GOOGLE_CLOUD",
];

/// All the environment names that can select a Claude Code cloud provider.
pub const CLAUDE_CODE_CLOUD_SELECTORS: &[&str] = CLAUDE_CODE_CREDENTIAL_NAMES.split_at(3).1;

/// A Claude Code cloud provider an organization can declare on a runner.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ClaudeCodeCloudProvider {
    Bedrock,
    Vertex,
    Foundry,
}

impl ClaudeCodeCloudProvider {
    pub const ALL: [Self; 3] = [Self::Bedrock, Self::Vertex, Self::Foundry];

    /// The selectors a declaration of this provider can supply.
    pub const fn selectors(self) -> &'static [&'static str] {
        match self {
            Self::Bedrock => &[BEDROCK_SELECTOR, MANTLE_SELECTOR],
            Self::Vertex => &[VERTEX_SELECTOR],
            Self::Foundry => &[FOUNDRY_SELECTOR],
        }
    }

    /// Whether a name supplies configuration for this provider.
    pub fn configures(self, name: &str) -> bool {
        let provider_names: &[&str] = match self {
            Self::Bedrock => &[
                "AWS_REGION",
                "AWS_DEFAULT_REGION",
                "AWS_PROFILE",
                "AWS_ACCESS_KEY_ID",
                "AWS_SECRET_ACCESS_KEY",
                "AWS_SESSION_TOKEN",
                "AWS_BEARER_TOKEN_BEDROCK",
                "AWS_SHARED_CREDENTIALS_FILE",
                "AWS_CONFIG_FILE",
                "ANTHROPIC_BEDROCK_BASE_URL",
                "ANTHROPIC_BEDROCK_MANTLE_BASE_URL",
                "ANTHROPIC_BEDROCK_REGION_PREFIX",
                "ANTHROPIC_BEDROCK_SERVICE_TIER",
                "ANTHROPIC_SMALL_FAST_MODEL_AWS_REGION",
                "CLAUDE_CODE_SKIP_BEDROCK_AUTH",
                "CLAUDE_CODE_SKIP_MANTLE_AUTH",
            ],
            Self::Vertex => &[
                "CLOUD_ML_REGION",
                "ANTHROPIC_VERTEX_PROJECT_ID",
                "ANTHROPIC_VERTEX_BASE_URL",
                "GOOGLE_APPLICATION_CREDENTIALS",
                "CLAUDE_CODE_SKIP_VERTEX_AUTH",
            ],
            Self::Foundry => &[
                "ANTHROPIC_FOUNDRY_RESOURCE",
                "ANTHROPIC_FOUNDRY_BASE_URL",
                "ANTHROPIC_FOUNDRY_API_KEY",
                "ANTHROPIC_FOUNDRY_AUTH_TOKEN",
                "CLAUDE_CODE_SKIP_FOUNDRY_AUTH",
            ],
        };
        provider_names.contains(&name)
            || (self == Self::Vertex && name.starts_with("VERTEX_REGION_CLAUDE_"))
            || matches!(
                name,
                "ANTHROPIC_DEFAULT_OPUS_MODEL"
                    | "ANTHROPIC_DEFAULT_SONNET_MODEL"
                    | "ANTHROPIC_DEFAULT_HAIKU_MODEL"
            )
    }
}

/// The credential side a requirement admits.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum IntegrationAs {
    #[serde(rename = "member")]
    Member,
    #[serde(rename = "org")]
    Org,
    #[serde(rename = "any")]
    Any,
}

/// The effective credential side of each integration a workflow requires.
pub type IntegrationRequirement = BTreeMap<IntegrationProvider, IntegrationAs>;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) enum RequirementRefusal {
    Undeclared,
    SideWidened,
}

impl RequirementRefusal {
    pub(crate) fn integration_code(self) -> &'static str {
        match self {
            Self::Undeclared => "integration_undeclared",
            Self::SideWidened => "integration_side_widened",
        }
    }

    pub(crate) fn secret_code(self) -> &'static str {
        match self {
            Self::Undeclared => "secret_undeclared",
            Self::SideWidened => "secret_side_widened",
        }
    }
}

type ResolvedRequirement<K> = (BTreeMap<K, IntegrationAs>, BTreeMap<K, RequirementRefusal>);

/// Resolve a root declaration (`parent: None`) or a stage override. A stage with no
/// integration entries keeps the parent's providers. The result omits refused entries.
pub(crate) fn effective_integration_requirement(
    parent: Option<&IntegrationRequirement>,
    requires: Option<&RootRequires>,
) -> ResolvedRequirement<IntegrationProvider> {
    effective_requirement(
        parent,
        requires.map(|requires| (&requires.integrations, requires.acting_as)),
        |entry| entry.acting_as,
    )
}

/// Resolve a root declaration or stage override. A stage that names no secret keys keeps
/// its parent's keys. The result omits refused entries.
pub(crate) fn effective_secret_requirement(
    parent: Option<&BTreeMap<String, IntegrationAs>>,
    requires: Option<&RootRequires>,
) -> ResolvedRequirement<String> {
    effective_requirement(
        parent,
        requires.map(|requires| (&requires.secrets, requires.acting_as)),
        |side| *side,
    )
}

fn effective_requirement<K: Clone + Ord, E>(
    parent: Option<&BTreeMap<K, IntegrationAs>>,
    declaration: Option<(&BTreeMap<K, E>, Option<IntegrationAs>)>,
    entry_side: impl Fn(&E) -> Option<IntegrationAs>,
) -> ResolvedRequirement<K> {
    let mut refused = BTreeMap::new();
    let Some((entries, default_side)) = declaration else {
        return (parent.cloned().unwrap_or_default(), refused);
    };
    let keys: Vec<_> = if entries.is_empty() {
        parent.into_iter().flat_map(BTreeMap::keys).collect()
    } else {
        entries.keys().collect()
    };
    let mut effective = BTreeMap::new();
    for key in keys {
        let inherited = match parent {
            None => IntegrationAs::Any,
            Some(parent) => match parent.get(key) {
                Some(&side) => side,
                None => {
                    refused.insert(key.clone(), RequirementRefusal::Undeclared);
                    continue;
                }
            },
        };
        let side = entries
            .get(key)
            .and_then(&entry_side)
            .or(default_side)
            .unwrap_or(inherited);
        if inherited == IntegrationAs::Any || inherited == side {
            effective.insert(key.clone(), side);
        } else {
            refused.insert(key.clone(), RequirementRefusal::SideWidened);
        }
    }
    (effective, refused)
}

/// One entry of `requires.integrations`.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Integration {
    /// The entry's own `as`, overriding the block's; `None` when not written.
    pub acting_as: Option<IntegrationAs>,
    /// The entry's bindings by name; empty when it declares none.
    pub bindings: BTreeMap<String, IntegrationBinding>,
    /// The root's GitHub repositories in declaration order, empty when omitted.
    pub repositories: Vec<String>,
}

/// An integration binding: a kind its provider lists, which the schema closes per
/// provider before this is decoded, and an optional default.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IntegrationBinding {
    pub kind: String,
    pub default: Option<String>,
}

/// The key of a binding reference, the text after `$`: flat when it holds no `.`, otherwise
/// the integration before its last `.` and the binding's name after it, so a provider id that
/// holds a dot, such as `gitlab.com`, stays unambiguous. Every reader of a reference splits it
/// here, and `Display` joins it back: a name is an identifier and holds no `.`, so the joined
/// key splits to the same pair.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BindingKey<'a> {
    /// A key of the root's flat `bindings` block.
    Flat(&'a str),
    /// A binding declared under `requires.integrations.<integration>.bindings`.
    Integration { integration: &'a str, name: &'a str },
}

impl<'a> BindingKey<'a> {
    /// Splits `key` at its last `.`, whether or not it is well formed.
    pub fn split(key: &'a str) -> Self {
        match key.rsplit_once('.') {
            Some((integration, name)) => Self::Integration { integration, name },
            None => Self::Flat(key),
        }
    }

    /// The split of a well-formed key, the text the schema's `BindingReference` admits after
    /// `$`: an identifier, or a lowercase dotted integration name, `.` and an identifier.
    pub fn parse(key: &'a str) -> Option<Self> {
        let split = Self::split(key);
        let well_formed = match split {
            Self::Flat(key) => useful_support::is_identifier(key),
            Self::Integration { integration, name } => {
                useful_support::is_identifier(name)
                    && integration
                        .bytes()
                        .next()
                        .is_some_and(|byte| byte.is_ascii_lowercase())
                    && integration.bytes().all(|byte| {
                        byte.is_ascii_lowercase()
                            || byte.is_ascii_digit()
                            || matches!(byte, b'_' | b'.')
                    })
            }
        };
        well_formed.then_some(split)
    }
}

impl fmt::Display for BindingKey<'_> {
    /// The key as a reference writes it after `$`: the flat key, or `<integration>.<name>`.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Flat(key) => formatter.write_str(key),
            Self::Integration { integration, name } => write!(formatter, "{integration}.{name}"),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Binding {
    pub kind: BindingKind,
    pub default: Option<BindingValue>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum BindingKind {
    #[serde(rename = "connection")]
    Connection,
    #[serde(rename = "linear.team")]
    LinearTeam,
    #[serde(rename = "linear.state")]
    LinearState,
    #[serde(rename = "github.repository")]
    GithubRepository,
    /// One organization member.
    #[serde(rename = "member")]
    Member,
    /// A list of organization members.
    #[serde(rename = "members")]
    Members,
    /// One workflow definition of the same project, named by a definition
    /// trigger.
    #[serde(rename = "definition")]
    Definition,
    #[serde(rename = "slack.channel")]
    SlackChannel,
}

impl BindingKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Connection => "connection",
            Self::LinearTeam => "linear.team",
            Self::LinearState => "linear.state",
            Self::GithubRepository => "github.repository",
            Self::Member => "member",
            Self::Members => "members",
            Self::Definition => "definition",
            Self::SlackChannel => "slack.channel",
        }
    }
}

/// A binding's default or bound value: a string for every kind but `members`, whose value is
/// a list. Serialized as written, a list as a JSON array.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(untagged)]
pub enum BindingValue {
    Text(String),
    List(Vec<String>),
}

impl BindingValue {
    /// Whether this value fits `kind`: a non-empty string, or for `members` a list of
    /// non-empty strings, empty included.
    pub fn fits(&self, kind: BindingKind) -> bool {
        match (self, kind) {
            (Self::List(items), BindingKind::Members) => items.iter().all(|item| !item.is_empty()),
            (Self::List(_), _) | (Self::Text(_), BindingKind::Members) => false,
            (Self::Text(text), _) => !text.is_empty(),
        }
    }

    /// The string of a value of any kind but `members`.
    pub fn as_text(&self) -> Option<&str> {
        match self {
            Self::Text(text) => Some(text),
            Self::List(_) => None,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Trigger {
    /// Starts a run of the workflow. No local command acts on `stop_before`, `priority`,
    /// `owner`, `busy_behavior`, a schedule rule or a definition rule.
    Start {
        on: StartRule,
        subject: Option<String>,
        inputs: BTreeMap<String, String>,
        stop_before: Option<StopBefore>,
        priority: Option<PriorityDeclaration>,
        owner: Option<OwnerDeclaration>,
        /// None when the trigger declares none, which reads as `skip`.
        busy_behavior: Option<BusyBehavior>,
    },
    /// Acts on the live run for the event's subject.
    Control {
        on: TriggerRule,
        control: TriggerControlAction,
    },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TriggerRule {
    /// As written: a binding reference, `$` followed by the binding key, or the bare id of a
    /// declared integration.
    pub source: String,
    pub event: String,
    pub condition: Option<String>,
    /// A pull request start trigger's head branch prefix as written.
    pub head_branch_prefix: Option<String>,
}

/// What a start trigger evaluates: a provider event, a timetable or the end of another
/// definition's run.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum StartRule {
    Event(TriggerRule),
    /// A cron expression and its time zone, both as written.
    Schedule {
        cron: String,
        timezone: String,
    },
    /// A run of the bound definition that ended with one of `outcomes`.
    Definition {
        /// A binding reference as written, `$` followed by the binding key.
        definition: String,
        /// The outcome names in the order written; one name written alone is a list of one.
        outcomes: Vec<String>,
    },
}

/// A start trigger's `stopBefore`: the event's label list and the prefix that, followed
/// by a root step's name, stops the run before that step.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct StopBefore {
    /// An `event.<path>` as written.
    pub labels: String,
    pub prefix: String,
}

/// A start trigger's priority as written, either a number or an event label declaration.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(untagged)]
pub enum PriorityDeclaration {
    Literal(i32),
    Labels { labels: String, prefix: String },
}

/// A start trigger's `busyBehavior`: what a start does while the subject's slot is busy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BusyBehavior {
    Skip,
    QueueLatest,
}

impl BusyBehavior {
    /// The value as written.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Skip => "skip",
            Self::QueueLatest => "queueLatest",
        }
    }
}

/// A start trigger's `owner`, the short form read as `from` alone.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct OwnerDeclaration {
    pub from: OwnerSource,
    /// A binding reference of kind `members`, `$` followed by the binding key.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub only: Option<String>,
    /// A binding reference of kind `members`, `$` followed by the binding key.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub except: Option<String>,
}

/// Who a run belongs to, as written: serialized as the string or list the root declares.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(untagged)]
pub enum OwnerSource {
    /// One `event.<path>`, a provider user.
    Event(String),
    /// `event.<path>` values taken in order.
    Events(Vec<String>),
    /// A binding reference of kind `member`, `$` followed by the binding key.
    Binding(String),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TriggerControlAction {
    Named(String),
    Conditional {
        when: String,
        then: String,
        otherwise: String,
    },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ExportDefinition {
    pub(crate) source: SourceReference,
    pub(crate) presentation: Option<ExportPresentation>,
}

/// An export's source or `outcome.from` as written: one output reference, or a `firstOf` of
/// two to sixteen distinct output references in the order they are tried. Validation checks
/// the two forms by different rules, so the list of one a single reference resolves to is
/// not written here.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum SourceReference {
    Reference(OutputReference),
    FirstOf(Vec<OutputReference>),
}

/// The `outcome` block: the output that names a succeeded run's outcome, the name a failed
/// run takes and the name one takes whose failing step was the host's.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct OutcomeDeclaration {
    pub(crate) from: SourceReference,
    pub(crate) on_failure: String,
    pub(crate) on_infrastructure: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ExportPresentation {
    pub(crate) title: Option<PresentationSource>,
    pub(crate) description: Option<PresentationSource>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum PresentationSource {
    Literal(String),
    Reference(OutputReference),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum InputDeclaration {
    Text {
        optional: bool,
        default: Option<String>,
    },
    Json {
        schema: Option<String>,
        optional: bool,
        default: Option<JsonDefault>,
    },
    File {
        media_type: Option<String>,
    },
    Attachments {
        optional: bool,
    },
}

/// A JSON input's default: a file path relative to the workflow file, or the literal value
/// when the YAML value is not text.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum JsonDefault {
    File(String),
    Literal(Value),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum DeclaredWorkspace {
    New,
    Write,
    Read,
    None,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct StepDefinition {
    pub(crate) body: NodeBody,
    pub(crate) control_dependencies: Vec<String>,
    pub(crate) workspace: Option<DeclaredWorkspace>,
    pub(crate) workspace_rebuild: Option<WorkspaceRebuild>,
    pub(crate) workspace_checkpoint: Option<WorkspaceRebuild>,
    pub(crate) recovery: Option<StepRecovery>,
    /// A `cmd` step's `infrastructureExitCodes`; empty for every other step.
    pub(crate) infrastructure_exit_codes: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct WorkspaceRebuild {
    pub(crate) argv: Vec<String>,
    pub(crate) inputs: BTreeMap<String, ValueReference>,
    pub(crate) environment_passthrough: Option<BTreeSet<String>>,
    pub(crate) infrastructure_exit_codes: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct StepRecovery {
    pub(crate) retries: u8,
    pub(crate) handler: Option<RecoveryHandler>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum RecoveryHandler {
    Command {
        argv: Vec<String>,
        cwd: Option<String>,
        environment_passthrough: Option<BTreeSet<String>>,
    },
    Agent {
        profile: String,
        prompt: String,
        cwd: Option<String>,
        environment_passthrough: Option<BTreeSet<String>>,
    },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct FinalizerDefinition {
    pub(crate) body: NodeBody,
    pub(crate) after: Vec<String>,
    pub(crate) workspace: Option<DeclaredWorkspace>,
    pub(crate) when: BTreeSet<FinalizationTrigger>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd)]
#[serde(rename_all = "snake_case")]
pub enum FinalizationTrigger {
    Succeeded,
    Failed,
    Cancelled,
}

impl FinalizationTrigger {
    pub(crate) fn all() -> BTreeSet<Self> {
        [Self::Succeeded, Self::Failed, Self::Cancelled]
            .into_iter()
            .collect()
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct AgentProfile {
    pub(crate) harness: ValidatedHarness,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum NodeBody {
    Command(CommandNode),
    Agent(AgentNode),
    Workflow(WorkflowNode),
}

/// A step that runs another workflow file of the same tree as a child run. It has no
/// `CommonNode`: its outputs are derived from the child and its edges, not dataflow,
/// order it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct WorkflowNode {
    pub(crate) workflow: String,
    pub(crate) inputs: BTreeMap<String, ValueReference>,
    pub(crate) edges: BTreeMap<String, EdgeTarget>,
    pub(crate) for_each: Option<ForEach>,
}

/// A `workflow` step's `forEach`: the list the step runs one child for each element of,
/// and the child outcome taken for an empty list. The reference string form decodes with
/// `empty` absent.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ForEach {
    pub(crate) items: ValueReference,
    pub(crate) empty: Option<String>,
}

/// Where an `on` edge leads: a step, which may be the step itself or an earlier one, an
/// exit, a limited edge or a wait. A wait names the step a hand-back continues at in
/// `on_hand_back`, required for `approval` and refused otherwise, and carries `rule`
/// exactly when it is `external`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum EdgeTarget {
    Step(String),
    Exit(String),
    /// `{then, limit, else}`: `then` as authored, which validation requires to be a step,
    /// and `else_` an unlimited target.
    Limited {
        then: String,
        limit: u32,
        else_: Box<EdgeTarget>,
    },
    Wait {
        kind: WaitKind,
        runner: WaitRunner,
        then: Box<EdgeTarget>,
        on_hand_back: Option<String>,
        rule: Option<WaitRule>,
    },
    /// `{wait: host, then, limit, else}`: `then` as authored, which validation
    /// requires to be the step whose edge it is, and `limit` and `else_` as authored,
    /// which validation requires; `else_` is never limited nor a host wait.
    HostWait {
        then: String,
        limit: Option<u32>,
        else_: Option<Box<EdgeTarget>>,
    },
}

/// A wait's rule `{source, event, where}`: authored on an `external` wait, derived for the
/// local kinds. `event` is read as one name or a list and always written as a list.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WaitRule {
    pub source: String,
    #[serde(deserialize_with = "one_or_many")]
    pub event: Vec<String>,
    #[serde(rename = "where")]
    pub where_: String,
}

pub(crate) fn one_or_many<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Vec<String>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum OneOrMany {
        One(String),
        Many(Vec<String>),
    }
    Ok(match OneOrMany::deserialize(deserializer)? {
        OneOrMany::One(event) => vec![event],
        OneOrMany::Many(events) => events,
    })
}

/// Whether a wait edge retains its Cloud runner or permits it to be released.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum WaitRunner {
    #[default]
    Keep,
    Release,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WaitKind {
    Answer,
    Approval,
    Repair,
    Stop,
    External,
    Children,
    Host,
    Credential,
}

impl WaitKind {
    /// The kind's name as the format and the records spell it.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Answer => "answer",
            Self::Approval => "approval",
            Self::Repair => "repair",
            Self::Stop => "stop",
            Self::External => "external",
            Self::Children => "children",
            Self::Host => "host",
            Self::Credential => "credential",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct CommandNode {
    pub(crate) common: CommonNode,
    pub(crate) inputs: BTreeMap<String, ValueReference>,
    pub(crate) argv: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct AgentNode {
    pub(crate) common: CommonNode,
    pub(crate) agent: Agent,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FailurePolicy {
    #[default]
    Required,
    Advisory,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct CommonNode {
    pub(crate) failure_policy: FailurePolicy,
    pub(crate) condition: Option<ConditionPredicate>,
    pub(crate) cwd: Option<String>,
    /// The node's own `environmentPassthrough`: `None` when absent, so the node receives
    /// every name the root declares, distinct from an empty list.
    pub(crate) environment_passthrough: Option<BTreeSet<String>>,
    pub(crate) outputs: BTreeMap<String, Output>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum ConditionPredicate {
    All(Vec<ConditionPredicate>),
    Any(Vec<ConditionPredicate>),
    Not(Box<ConditionPredicate>),
    Equals([ConditionOperand; 2]),
    Exists(ConditionSelector),
    Disposition {
        node: String,
        is: TerminalDisposition,
    },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum ConditionOperand {
    Reference {
        reference: ValueReference,
        pointer: Option<String>,
    },
    Literal(Value),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ConditionSelector {
    pub(crate) reference: ValueReference,
    pub(crate) pointer: String,
}

/// A `{ref}` value. `Wait` (`wait.<field>`, a field of the control that resolved the wait
/// leading to the step) and `ControlsAnswers` (`controls.answers`, the answers recorded for
/// the step's questions) decode only in a `workflow` step's inputs, as does `Item` (`item`,
/// or `item.<field>` with `field` set), the element a `forEach` step's child runs for.
/// `FirstOf` (`{firstOf}`, two to sixteen distinct output references in the order they are
/// tried) decodes only in an ordinary step's `inputs` and agent message.
/// `WorkspacePoint` (`workspace.point`) decodes only in a rebuild's or checkpoint's `inputs`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum ValueReference {
    Input { name: String },
    Output(OutputReference),
    WorkspacePoint,
    FinalizationContext,
    Wait { field: String },
    ControlsAnswers,
    Item { field: Option<String> },
    FirstOf(Vec<OutputReference>),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct OutputReference {
    pub(crate) node: String,
    pub(crate) output: String,
}

/// A declared output, or one a `workflow` step derives from its child: `ChildExport` is a
/// `text` or `json` export of the child and `ChildOutcome` the child's recorded outcome.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum Output {
    TextPath { path: String },
    TextAgentResponse,
    JsonPath { path: String, schema: String },
    JsonAgentResult { schema: String },
    FilePath { path: String, media_type: String },
    GitBranchWorkspace,
    ChildExport { value_type: WorkflowValueType },
    ChildOutcome,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Agent {
    pub(crate) profile: String,
    pub(crate) system_prompt: String,
    pub(crate) message: AgentMessage,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct AgentMessage {
    pub(crate) text: Vec<MessageSource>,
    pub(crate) attachments: Vec<MessageSource>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum MessageSource {
    File { path: String },
    Reference(ValueReference),
}
