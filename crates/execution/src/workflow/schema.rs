use std::collections::{BTreeMap, BTreeSet};

use serde::Deserialize;
use serde_json::Value;

use super::document::{
    Agent, AgentMessage, AgentNode, AgentProfile, Binding, BindingKind, BindingValue, BusyBehavior,
    CommandNode, CommonNode, ConditionOperand, ConditionPredicate, ConditionSelector,
    DeclaredWorkspace, EdgeTarget, ExportDefinition, ExportPresentation, FailurePolicy,
    FinalizationTrigger, FinalizerDefinition, ForEach, InputDeclaration, Integration,
    IntegrationAs, IntegrationBinding, IntegrationProvider, JsonDefault, MessageSource, NodeBody,
    OutcomeDeclaration, Output, OutputReference, OwnerDeclaration, OwnerSource, PresentationSource,
    PriorityDeclaration, RecoveryHandler, RootBlocks, RootRequires, SourceReference, StartRule,
    StepDefinition, StepRecovery, StopBefore, Trigger, TriggerControlAction, TriggerRule,
    ValueReference, WaitKind, WaitRule, WaitRunner, WorkflowDocument, WorkflowNode,
    WorkspaceRebuild,
};
use super::mirror::{MirrorBlock, MirrorState};
use super::runner_loss::{RunnerLoss, RunnerLossAfter, RunnerLossHandling};
use super::slack::{SlackBlock, SlackTransition};
use super::validated::ValidatedHarness;
use super::{claude_code, codex, pi};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct WorkflowDto {
    #[serde(rename = "schemaVersion")]
    schema_version: u8,
    description: Option<String>,
    #[serde(
        rename = "environmentPassthrough",
        default,
        deserialize_with = "deserialize_environment_passthrough"
    )]
    environment_passthrough: BTreeSet<String>,
    #[serde(default)]
    inputs: BTreeMap<String, InputDeclarationDto>,
    #[serde(rename = "agentProfiles", default)]
    agent_profiles: BTreeMap<String, AgentProfileDto>,
    steps: BTreeMap<String, StepDto>,
    #[serde(default)]
    finalizers: BTreeMap<String, FinalizerDto>,
    #[serde(default)]
    exports: BTreeMap<String, ExportDto>,
    #[serde(default)]
    outcomes: Vec<String>,
    outcome: Option<OutcomeDto>,
    name: Option<String>,
    version: Option<String>,
    subject: Option<String>,
    programs: Option<Vec<String>>,
    exclude: Option<Vec<String>>,
    requires: Option<RequiresDto>,
    bindings: Option<BTreeMap<String, BindingDto>>,
    triggers: Option<BTreeMap<String, TriggerDto>>,
    mirror: Option<MirrorDto>,
    slack: Option<SlackDto>,
    #[serde(rename = "runnerLoss")]
    runner_loss: Option<RunnerLossDto>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RunnerLossDto {
    handling: RunnerLossHandling,
    after: Option<String>,
}

impl RunnerLossDto {
    fn into_block(self) -> Option<RunnerLoss> {
        let after = match self.after {
            Some(text) => Some(RunnerLossAfter::parse(text)?),
            None => None,
        };
        Some(RunnerLoss {
            handling: self.handling,
            after,
        })
    }
}

#[derive(Deserialize)]
#[serde(tag = "kind", deny_unknown_fields)]
enum InputDeclarationDto {
    #[serde(rename = "text")]
    Text {
        description: Option<String>,
        optional: Option<bool>,
        default: Option<String>,
    },
    #[serde(rename = "json")]
    Json {
        description: Option<String>,
        schema: Option<String>,
        optional: Option<bool>,
        // A present `null` is a literal default, distinct from an absent one.
        #[serde(default, deserialize_with = "deserialize_present_value")]
        default: Option<Value>,
    },
    #[serde(rename = "file")]
    File {
        description: Option<String>,
        #[serde(rename = "mediaType")]
        media_type: Option<String>,
    },
    #[serde(rename = "attachments")]
    Attachments {
        description: Option<String>,
        optional: Option<bool>,
    },
}

fn deserialize_present_value<'de, D>(deserializer: D) -> Result<Option<Value>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Value::deserialize(deserializer).map(Some)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RequiresDto {
    #[serde(default)]
    tools: Vec<String>,
    check: Option<CommandDto>,
    #[serde(rename = "as")]
    acting_as: Option<IntegrationAs>,
    #[serde(default)]
    integrations: BTreeMap<IntegrationProvider, IntegrationDto>,
    #[serde(default)]
    secrets: BTreeMap<String, SecretDto>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SecretDto {
    #[serde(rename = "as")]
    acting_as: Option<IntegrationAs>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IntegrationDto {
    #[serde(rename = "as")]
    acting_as: Option<IntegrationAs>,
    #[serde(default)]
    bindings: BTreeMap<String, IntegrationBindingDto>,
    #[serde(default)]
    repositories: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IntegrationBindingDto {
    kind: String,
    default: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BindingDto {
    kind: BindingKind,
    default: Option<BindingValue>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MirrorDto {
    linear: MirrorLinearDto,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct SlackDto {
    channel: Option<String>,
    #[serde(default)]
    on_step: BTreeMap<String, BTreeMap<SlackTransition, SlackHookDto>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SlackHookDto {
    message: String,
}

impl SlackDto {
    fn into_block(self) -> SlackBlock {
        SlackBlock {
            channel: self.channel.map(|key| match key.strip_prefix('$') {
                Some(rest) => rest.to_owned(),
                None => key,
            }),
            on_step: self
                .on_step
                .into_iter()
                .map(|(step, hooks)| {
                    let messages = hooks
                        .into_iter()
                        .map(|(transition, hook)| (transition, hook.message))
                        .collect();
                    (step, messages)
                })
                .collect(),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct MirrorLinearDto {
    issue: String,
    on_start: Option<MirrorCommentDto>,
    on_stage: Option<MirrorCommentDto>,
    on_wait: Option<MirrorCommentDto>,
    #[serde(default)]
    on_outcome: BTreeMap<String, MirrorStateDto>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MirrorCommentDto {
    comment: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MirrorStateDto {
    state: String,
    unless: Option<String>,
}

impl MirrorDto {
    /// The block with its strings as written: the schema fixed `issue` as `inputs.<name>`
    /// and each state as `$<key>`; templates and guards are checked with the tree.
    fn into_block(self) -> MirrorBlock {
        let linear = self.linear;
        let unprefixed = |value: String, prefix: &str| match value.strip_prefix(prefix) {
            Some(rest) => rest.to_owned(),
            None => value,
        };
        let comment = |hook: Option<MirrorCommentDto>| hook.map(|hook| hook.comment);
        MirrorBlock {
            issue: unprefixed(linear.issue, "inputs."),
            on_start: comment(linear.on_start),
            on_stage: comment(linear.on_stage),
            on_wait: comment(linear.on_wait),
            on_outcome: linear
                .on_outcome
                .into_iter()
                .map(|(outcome, state)| {
                    (
                        outcome,
                        MirrorState {
                            state: unprefixed(state.state, "$"),
                            unless: state.unless,
                        },
                    )
                })
                .collect(),
        }
    }
}

#[derive(Deserialize)]
#[serde(untagged)]
enum TriggerDto {
    Start(StartTriggerDto),
    Control(ControlTriggerDto),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StartTriggerDto {
    on: StartRuleDto,
    subject: Option<String>,
    inputs: BTreeMap<String, String>,
    #[serde(rename = "stopBefore")]
    stop_before: Option<StopBeforeDto>,
    priority: Option<PriorityDto>,
    owner: Option<OwnerDto>,
    #[serde(rename = "busyBehavior")]
    busy_behavior: Option<BusyBehaviorDto>,
}

#[derive(Deserialize)]
enum BusyBehaviorDto {
    #[serde(rename = "skip")]
    Skip,
    #[serde(rename = "queueLatest")]
    QueueLatest,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum StartRuleDto {
    Event(TriggerRuleDto),
    Schedule(ScheduleRuleDto),
    Definition(DefinitionRuleDto),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ScheduleRuleDto {
    schedule: String,
    timezone: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DefinitionRuleDto {
    definition: String,
    outcome: OutcomeNamesDto,
}

/// One outcome name, or a list of them.
#[derive(Deserialize)]
#[serde(untagged)]
enum OutcomeNamesDto {
    One(String),
    Many(Vec<String>),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StopBeforeDto {
    labels: String,
    prefix: String,
}

#[derive(Deserialize)]
#[serde(untagged, deny_unknown_fields)]
enum PriorityDto {
    Literal(i32),
    Labels { labels: String, prefix: String },
}

#[derive(Deserialize)]
#[serde(untagged)]
enum OwnerDto {
    Filtered(FilteredOwnerDto),
    Source(OwnerSourceDto),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FilteredOwnerDto {
    from: OwnerSourceDto,
    only: Option<String>,
    except: Option<String>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum OwnerSourceDto {
    One(String),
    List(Vec<String>),
}

impl OwnerSourceDto {
    /// The schema fixed a string as `event.<path>` or `$<key>` and a list as event paths.
    fn into_source(self) -> OwnerSource {
        match self {
            Self::One(reference) if reference.starts_with('$') => OwnerSource::Binding(reference),
            Self::One(path) => OwnerSource::Event(path),
            Self::List(paths) => OwnerSource::Events(paths),
        }
    }
}

impl OwnerDto {
    fn into_declaration(self) -> OwnerDeclaration {
        match self {
            Self::Filtered(owner) => OwnerDeclaration {
                from: owner.from.into_source(),
                only: owner.only,
                except: owner.except,
            },
            Self::Source(source) => OwnerDeclaration {
                from: source.into_source(),
                only: None,
                except: None,
            },
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ControlTriggerDto {
    on: TriggerRuleDto,
    control: TriggerControlDto,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TriggerRuleDto {
    source: String,
    event: String,
    #[serde(rename = "where")]
    condition: Option<String>,
    #[serde(
        rename = "headBranchPrefix",
        default,
        deserialize_with = "deserialize_head_branch_prefix"
    )]
    head_branch_prefix: Option<String>,
}

fn deserialize_head_branch_prefix<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let prefix = String::deserialize(deserializer)?;
    // JSON Schema's maxLength counts characters. The trigger limit is in UTF-8 bytes.
    if prefix.len() > 255 {
        return Err(serde::de::Error::custom(
            "headBranchPrefix exceeds 255 bytes",
        ));
    }
    Ok(Some(prefix))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TriggerControlDto {
    // The schema admits only `bySubject`.
    #[serde(rename = "run")]
    _run: String,
    action: TriggerControlActionDto,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum TriggerControlActionDto {
    Named(String),
    Conditional(ConditionalControlActionDto),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConditionalControlActionDto {
    when: String,
    then: String,
    #[serde(rename = "else")]
    otherwise: String,
}

impl TriggerRuleDto {
    fn into_rule(self) -> TriggerRule {
        TriggerRule {
            source: self.source,
            event: self.event,
            condition: self.condition,
            head_branch_prefix: self.head_branch_prefix,
        }
    }
}

impl TriggerDto {
    fn into_trigger(self) -> Trigger {
        match self {
            Self::Start(start) => Trigger::Start {
                on: match start.on {
                    StartRuleDto::Event(rule) => StartRule::Event(rule.into_rule()),
                    StartRuleDto::Schedule(rule) => StartRule::Schedule {
                        cron: rule.schedule,
                        timezone: rule.timezone,
                    },
                    StartRuleDto::Definition(rule) => StartRule::Definition {
                        definition: rule.definition,
                        outcomes: match rule.outcome {
                            OutcomeNamesDto::One(name) => vec![name],
                            OutcomeNamesDto::Many(names) => names,
                        },
                    },
                },
                subject: start.subject,
                inputs: start.inputs,
                stop_before: start.stop_before.map(|stop_before| StopBefore {
                    labels: stop_before.labels,
                    prefix: stop_before.prefix,
                }),
                priority: start.priority.map(|priority| match priority {
                    PriorityDto::Literal(value) => PriorityDeclaration::Literal(value),
                    PriorityDto::Labels { labels, prefix } => {
                        PriorityDeclaration::Labels { labels, prefix }
                    }
                }),
                owner: start.owner.map(OwnerDto::into_declaration),
                busy_behavior: start.busy_behavior.map(|behavior| match behavior {
                    BusyBehaviorDto::Skip => BusyBehavior::Skip,
                    BusyBehaviorDto::QueueLatest => BusyBehavior::QueueLatest,
                }),
            },
            Self::Control(control) => Trigger::Control {
                on: control.on.into_rule(),
                control: match control.control.action {
                    TriggerControlActionDto::Named(name) => TriggerControlAction::Named(name),
                    TriggerControlActionDto::Conditional(action) => {
                        TriggerControlAction::Conditional {
                            when: action.when,
                            then: action.then,
                            otherwise: action.otherwise,
                        }
                    }
                },
            },
        }
    }
}

impl InputDeclarationDto {
    fn into_declaration(self) -> InputDeclaration {
        // Descriptions are authoring metadata and do not participate in execution.
        match self {
            Self::Text {
                description: _description,
                optional,
                default,
            } => InputDeclaration::Text {
                optional: optional == Some(true),
                default,
            },
            Self::Json {
                description: _description,
                schema,
                optional,
                default,
            } => InputDeclaration::Json {
                schema,
                optional: optional == Some(true),
                default: default.map(|value| match value {
                    Value::String(path) => JsonDefault::File(path),
                    literal => JsonDefault::Literal(literal),
                }),
            },
            Self::File {
                description: _description,
                media_type,
            } => InputDeclaration::File { media_type },
            Self::Attachments {
                description: _description,
                optional,
            } => InputDeclaration::Attachments {
                optional: optional == Some(true),
            },
        }
    }
}

#[derive(Deserialize)]
#[serde(untagged)]
enum WorkspaceDto {
    Shorthand(WorkspaceTypeDto),
    Object(Box<WorkspaceObjectDto>),
}

impl WorkspaceDto {
    fn into_parts(
        self,
    ) -> (
        DeclaredWorkspace,
        Option<WorkspaceRebuildDto>,
        Option<WorkspaceRebuildDto>,
    ) {
        match self {
            Self::Shorthand(mode) => (mode.into(), None, None),
            Self::Object(object) => (object.mode.into(), object.rebuild, object.checkpoint),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WorkspaceObjectDto {
    #[serde(rename = "type")]
    mode: WorkspaceTypeDto,
    rebuild: Option<WorkspaceRebuildDto>,
    checkpoint: Option<WorkspaceRebuildDto>,
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum WorkspaceTypeDto {
    New,
    Write,
    Read,
    None,
}

impl From<WorkspaceTypeDto> for DeclaredWorkspace {
    fn from(value: WorkspaceTypeDto) -> Self {
        match value {
            WorkspaceTypeDto::New => Self::New,
            WorkspaceTypeDto::Write => Self::Write,
            WorkspaceTypeDto::Read => Self::Read,
            WorkspaceTypeDto::None => Self::None,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WorkspaceRebuildDto {
    argv: Vec<String>,
    #[serde(default)]
    inputs: BTreeMap<String, ReferenceDto>,
    #[serde(
        rename = "environmentPassthrough",
        default,
        deserialize_with = "deserialize_node_environment_passthrough"
    )]
    environment_passthrough: Option<BTreeSet<String>>,
    #[serde(rename = "infrastructureExitCodes", default)]
    infrastructure_exit_codes: Vec<u8>,
}

impl WorkspaceRebuildDto {
    fn into_command(self) -> Option<WorkspaceRebuild> {
        Some(WorkspaceRebuild {
            argv: self.argv,
            inputs: parse_references(self.inputs, parse_workspace_rebuild_reference)?,
            environment_passthrough: self.environment_passthrough,
            infrastructure_exit_codes: self.infrastructure_exit_codes,
        })
    }
}

#[derive(Deserialize)]
#[serde(tag = "kind")]
enum StepDto {
    #[serde(rename = "cmd")]
    Command {
        #[serde(flatten)]
        body: CommandNodeDto,
        #[serde(rename = "dependsOn", default)]
        control_dependencies: Vec<String>,
        workspace: Option<WorkspaceDto>,
        recovery: Option<RecoveryDto>,
        #[serde(rename = "infrastructureExitCodes", default)]
        infrastructure_exit_codes: Vec<u8>,
    },
    #[serde(rename = "agent")]
    Agent {
        #[serde(flatten)]
        body: AgentNodeDto,
        #[serde(rename = "dependsOn", default)]
        control_dependencies: Vec<String>,
        workspace: Option<WorkspaceDto>,
        recovery: Option<RecoveryDto>,
    },
    #[serde(rename = "workflow")]
    Workflow {
        workflow: String,
        #[serde(default)]
        inputs: BTreeMap<String, ReferenceDto>,
        on: BTreeMap<String, EdgeTargetDto>,
        #[serde(rename = "forEach", default)]
        for_each: Option<ForEachDto>,
    },
}

/// `forEach` is a reference string like `outcome.from`, not a `{ref}` object, or the
/// object `{items, empty}`.
#[derive(Deserialize)]
#[serde(untagged)]
enum ForEachDto {
    Reference(String),
    Object(ForEachObjectDto),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ForEachObjectDto {
    items: String,
    #[serde(default)]
    empty: Option<String>,
}

impl ForEachDto {
    fn into_for_each(self) -> Option<ForEach> {
        let (items, empty) = match self {
            Self::Reference(items) => (items, None),
            Self::Object(ForEachObjectDto { items, empty }) => (items, empty),
        };
        Some(ForEach {
            items: parse_value_reference(&items)?,
            empty,
        })
    }
}

/// Untagged variants are tried in order; the objects deny unknown fields, so a `limit` on
/// a wait or a limited `else` decodes as neither. A host wait is tried before a wait, whose
/// kind would admit `host`.
#[derive(Deserialize)]
#[serde(untagged)]
enum EdgeTargetDto {
    Limited(LimitedTargetDto),
    HostWait(HostWaitTargetDto),
    Wait(WaitTargetDto),
    Target(String),
}

/// `{wait: host, then, limit, else}`; validation requires `limit` and `else`, which the
/// schema leaves optional.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HostWaitTargetDto {
    #[serde(rename = "wait")]
    _wait: HostWaitKindDto,
    then: String,
    #[serde(default)]
    limit: Option<u32>,
    #[serde(default, rename = "else")]
    else_: Option<ElseTargetDto>,
}

#[derive(Deserialize)]
enum HostWaitKindDto {
    #[serde(rename = "host")]
    Host,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LimitedTargetDto {
    then: String,
    limit: u32,
    #[serde(rename = "else")]
    else_: ElseTargetDto,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum ElseTargetDto {
    Wait(WaitTargetDto),
    Target(String),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WaitTargetDto {
    wait: WaitKind,
    #[serde(default)]
    runner: WaitRunner,
    then: String,
    #[serde(default, rename = "onHandBack")]
    on_hand_back: Option<String>,
    #[serde(default)]
    rule: Option<WaitRule>,
}

impl EdgeTargetDto {
    fn into_target(self) -> EdgeTarget {
        match self {
            Self::Target(target) => parse_edge_target(target),
            Self::Wait(wait) => wait.into_target(),
            Self::Limited(limited) => EdgeTarget::Limited {
                then: limited.then,
                limit: limited.limit,
                else_: Box::new(limited.else_.into_target()),
            },
            Self::HostWait(host) => EdgeTarget::HostWait {
                then: host.then,
                limit: host.limit,
                else_: host.else_.map(|else_| Box::new(else_.into_target())),
            },
        }
    }
}

impl ElseTargetDto {
    fn into_target(self) -> EdgeTarget {
        match self {
            Self::Target(target) => parse_edge_target(target),
            Self::Wait(wait) => wait.into_target(),
        }
    }
}

impl WaitTargetDto {
    fn into_target(self) -> EdgeTarget {
        EdgeTarget::Wait {
            kind: self.wait,
            runner: self.runner,
            then: Box::new(parse_edge_target(self.then)),
            on_hand_back: self.on_hand_back,
            rule: self.rule,
        }
    }
}

/// `exit.<outcome>` names an outcome of the workflow; anything else is a step id, which
/// never contains a `.`.
fn parse_edge_target(target: String) -> EdgeTarget {
    match target.strip_prefix("exit.") {
        Some(outcome) => EdgeTarget::Exit(outcome.to_owned()),
        None => EdgeTarget::Step(target),
    }
}

#[derive(Deserialize)]
#[serde(tag = "kind")]
enum FinalizerDto {
    #[serde(rename = "cmd")]
    Command {
        #[serde(flatten)]
        body: CommandNodeDto,
        #[serde(default)]
        after: Vec<String>,
        workspace: Option<WorkspaceDto>,
        #[serde(default = "all_finalization_triggers")]
        when: BTreeSet<FinalizationTrigger>,
    },
    #[serde(rename = "agent")]
    Agent {
        #[serde(flatten)]
        body: AgentNodeDto,
        #[serde(default)]
        after: Vec<String>,
        workspace: Option<WorkspaceDto>,
        #[serde(default = "all_finalization_triggers")]
        when: BTreeSet<FinalizationTrigger>,
    },
}

fn all_finalization_triggers() -> BTreeSet<FinalizationTrigger> {
    FinalizationTrigger::all()
}

#[derive(Deserialize)]
struct CommandNodeDto {
    #[serde(flatten)]
    common: CommonNodeDto,
    #[serde(default)]
    inputs: BTreeMap<String, InputBindingDto>,
    command: CommandDto,
}

#[derive(Deserialize)]
struct AgentNodeDto {
    #[serde(flatten)]
    common: CommonNodeDto,
    agent: AgentDto,
}

#[derive(Deserialize)]
struct CommonNodeDto {
    #[serde(rename = "failurePolicy", default)]
    failure_policy: FailurePolicy,
    condition: Option<ConditionPredicateDto>,
    cwd: Option<String>,
    #[serde(
        rename = "environmentPassthrough",
        default,
        deserialize_with = "deserialize_node_environment_passthrough"
    )]
    environment_passthrough: Option<BTreeSet<String>>,
    #[serde(default)]
    outputs: BTreeMap<String, OutputDto>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CommandDto {
    argv: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RecoveryDto {
    retries: u8,
    handler: Option<RecoveryHandlerDto>,
}

#[derive(Deserialize)]
#[serde(tag = "kind", deny_unknown_fields)]
enum RecoveryHandlerDto {
    #[serde(rename = "cmd")]
    Command {
        command: CommandDto,
        cwd: Option<String>,
        #[serde(
            rename = "environmentPassthrough",
            default,
            deserialize_with = "deserialize_node_environment_passthrough"
        )]
        environment_passthrough: Option<BTreeSet<String>>,
    },
    #[serde(rename = "agent")]
    Agent {
        profile: String,
        prompt: String,
        cwd: Option<String>,
        #[serde(
            rename = "environmentPassthrough",
            default,
            deserialize_with = "deserialize_node_environment_passthrough"
        )]
        environment_passthrough: Option<BTreeSet<String>>,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct AgentProfileDto {
    harness: HarnessDto,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AgentDto {
    profile: String,
    #[serde(rename = "systemPrompt")]
    system_prompt: String,
    message: AgentMessageDto,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AgentMessageDto {
    text: Vec<MessageSourceDto>,
    #[serde(default)]
    attachments: Vec<MessageSourceDto>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum MessageSourceDto {
    File {
        file: String,
    },
    Reference {
        #[serde(rename = "ref")]
        reference: String,
    },
    /// The structural schema admits it only in an ordinary step's
    /// message.
    FirstOf {
        #[serde(rename = "firstOf")]
        sources: Vec<String>,
    },
}

#[derive(Deserialize)]
#[serde(tag = "kind")]
enum HarnessDto {
    #[serde(rename = "pi")]
    Pi { config: Value },
    #[serde(rename = "claude_code")]
    ClaudeCode { config: Value },
    #[serde(rename = "codex")]
    Codex { config: Value },
}

#[derive(Deserialize)]
#[serde(tag = "kind", deny_unknown_fields)]
enum OutputDto {
    #[serde(rename = "text")]
    Text {
        #[serde(rename = "from")]
        source: TextOutputSourceDto,
        path: Option<String>,
    },
    #[serde(rename = "json")]
    Json {
        #[serde(rename = "from")]
        source: JsonOutputSourceDto,
        path: Option<String>,
        schema: String,
    },
    #[serde(rename = "file")]
    File {
        #[serde(rename = "from")]
        source: PathOutputSourceDto,
        path: String,
        #[serde(rename = "mediaType")]
        media_type: String,
    },
    #[serde(rename = "git_branch")]
    GitBranch {
        #[serde(rename = "from")]
        source: WorkspaceOutputSourceDto,
    },
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum TextOutputSourceDto {
    Path,
    AgentResponse,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum JsonOutputSourceDto {
    Path,
    AgentResult,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum PathOutputSourceDto {
    Path,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum WorkspaceOutputSourceDto {
    Workspace,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum ConditionPredicateDto {
    All(ConditionAllDto),
    Any(ConditionAnyDto),
    Not(ConditionNotDto),
    Equals(ConditionEqualsDto),
    Exists(ConditionExistsDto),
    Disposition(ConditionDispositionDto),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConditionAllDto {
    all: Vec<ConditionPredicateDto>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConditionAnyDto {
    any: Vec<ConditionPredicateDto>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConditionNotDto {
    not: Box<ConditionPredicateDto>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConditionEqualsDto {
    equals: [ConditionOperandDto; 2],
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConditionExistsDto {
    exists: ConditionSelectorDto,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConditionDispositionDto {
    disposition: ConditionDispositionValueDto,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConditionDispositionValueDto {
    node: String,
    is: super::condition::TerminalDisposition,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum ConditionOperandDto {
    Reference(ConditionReferenceDto),
    Literal(ConditionLiteralDto),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConditionReferenceDto {
    #[serde(rename = "ref")]
    reference: String,
    pointer: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConditionLiteralDto {
    value: Value,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConditionSelectorDto {
    #[serde(rename = "ref")]
    reference: String,
    pointer: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReferenceDto {
    #[serde(rename = "ref")]
    reference: String,
}

/// A command node's input: a `{ref}`, or a `{firstOf}`, which the structural schema admits
/// only in an ordinary step's `inputs`.
#[derive(Deserialize)]
#[serde(untagged)]
enum InputBindingDto {
    Reference(ReferenceDto),
    FirstOf(FirstOfDto),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FirstOfDto {
    #[serde(rename = "firstOf")]
    sources: Vec<String>,
}

fn deserialize_environment_passthrough<'de, D>(
    deserializer: D,
) -> Result<BTreeSet<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let names = Vec::<String>::deserialize(deserializer)?;
    let mut allowed = BTreeSet::new();
    for name in names {
        if !super::admission::is_environment_passthrough_name(&name)
            || super::admission::is_managed_runner_private_environment_name(std::ffi::OsStr::new(
                &name,
            ))
            || !allowed.insert(name.clone())
        {
            return Err(serde::de::Error::custom(
                "invalid or duplicate environment passthrough name",
            ));
        }
    }
    Ok(allowed)
}

/// A node's `environmentPassthrough`, under the root list's name rules; present as
/// `Some` even when empty, so an absent list stays distinct.
fn deserialize_node_environment_passthrough<'de, D>(
    deserializer: D,
) -> Result<Option<BTreeSet<String>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    deserialize_environment_passthrough(deserializer).map(Some)
}

/// An export: the structural schema requires exactly one of `ref` and
/// `firstOf`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExportDto {
    #[serde(rename = "ref")]
    reference: Option<String>,
    #[serde(rename = "firstOf")]
    first_of: Option<Vec<String>>,
    presentation: Option<ExportPresentationDto>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OutcomeDto {
    from: OutcomeSourceDto,
    #[serde(rename = "onFailure")]
    on_failure: String,
    #[serde(rename = "onInfrastructure", default)]
    on_infrastructure: Option<String>,
}

/// `outcome.from`: an output reference string, or a `{firstOf}`.
#[derive(Deserialize)]
#[serde(untagged)]
enum OutcomeSourceDto {
    Reference(String),
    FirstOf(FirstOfDto),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExportPresentationDto {
    title: Option<PresentationSourceDto>,
    description: Option<PresentationSourceDto>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum PresentationSourceDto {
    Literal(PresentationLiteralDto),
    Reference(ReferenceDto),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PresentationLiteralDto {
    value: String,
}

impl PresentationSourceDto {
    fn into_source(self) -> Option<PresentationSource> {
        match self {
            Self::Literal(literal) => Some(PresentationSource::Literal(literal.value)),
            Self::Reference(reference) => {
                parse_output_reference(&reference.reference).map(PresentationSource::Reference)
            }
        }
    }
}

impl WorkflowDto {
    pub(super) fn into_document(
        self,
        step_order: Vec<String>,
        finalizer_order: Vec<String>,
    ) -> Option<WorkflowDocument> {
        let inputs = self
            .inputs
            .into_iter()
            .map(|(name, declaration)| (name, declaration.into_declaration()))
            .collect();
        let runner_loss = match self.runner_loss {
            Some(block) => Some(block.into_block()?),
            None => None,
        };
        let root = (self.programs.is_some()
            || self.exclude.is_some()
            || self.requires.is_some()
            || self.bindings.is_some()
            || self.triggers.is_some()
            || self.mirror.is_some()
            || self.slack.is_some()
            || runner_loss.is_some())
        .then(|| RootBlocks {
            programs: self.programs.unwrap_or_default(),
            exclude: self.exclude.unwrap_or_default(),
            requires: self.requires.map(|requires| RootRequires {
                tools: requires.tools,
                check: requires.check.map(|check| check.argv),
                acting_as: requires.acting_as,
                secrets: requires
                    .secrets
                    .into_iter()
                    .map(|(key, secret)| (key, secret.acting_as))
                    .collect(),
                integrations: requires
                    .integrations
                    .into_iter()
                    .map(|(provider, integration)| {
                        (
                            provider,
                            Integration {
                                acting_as: integration.acting_as,
                                repositories: integration.repositories,
                                bindings: integration
                                    .bindings
                                    .into_iter()
                                    .map(|(name, binding)| {
                                        (
                                            name,
                                            IntegrationBinding {
                                                kind: binding.kind,
                                                default: binding.default,
                                            },
                                        )
                                    })
                                    .collect(),
                            },
                        )
                    })
                    .collect(),
            }),
            bindings: self
                .bindings
                .unwrap_or_default()
                .into_iter()
                .map(|(key, binding)| {
                    (
                        key,
                        Binding {
                            kind: binding.kind,
                            default: binding.default,
                        },
                    )
                })
                .collect(),
            triggers: self
                .triggers
                .unwrap_or_default()
                .into_iter()
                .map(|(name, trigger)| (name, trigger.into_trigger()))
                .collect(),
            mirror: self.mirror.map(MirrorDto::into_block),
            slack: self.slack.map(SlackDto::into_block),
            runner_loss,
        });
        let agent_profiles = AgentProfileDto::into_agent_profiles(self.agent_profiles)?;
        let steps = self
            .steps
            .into_iter()
            .map(|(name, step)| step.into_step().map(|step| (name, step)))
            .collect::<Option<_>>()?;
        let finalizers = self
            .finalizers
            .into_iter()
            .map(|(name, finalizer)| {
                finalizer
                    .into_finalizer()
                    .map(|finalizer| (name, finalizer))
            })
            .collect::<Option<_>>()?;
        let exports = self
            .exports
            .into_iter()
            .map(|(name, reference)| {
                let source = match (&reference.reference, &reference.first_of) {
                    (Some(single), None) => {
                        SourceReference::Reference(parse_output_reference(single)?)
                    }
                    (None, Some(sources)) => {
                        SourceReference::FirstOf(parse_output_references(sources)?)
                    }
                    (Some(_), Some(_)) | (None, None) => return None,
                };
                let presentation = if let Some(presentation) = reference.presentation {
                    let title = match presentation.title {
                        Some(title) => Some(title.into_source()?),
                        None => None,
                    };
                    let description = match presentation.description {
                        Some(description) => Some(description.into_source()?),
                        None => None,
                    };
                    if title.is_none() && description.is_none() {
                        return None;
                    }
                    Some(ExportPresentation { title, description })
                } else {
                    None
                };
                Some((
                    name,
                    ExportDefinition {
                        source,
                        presentation,
                    },
                ))
            })
            .collect::<Option<_>>()?;

        let outcome = match self.outcome {
            Some(outcome) => Some(OutcomeDeclaration {
                from: match outcome.from {
                    OutcomeSourceDto::Reference(reference) => {
                        SourceReference::Reference(parse_output_reference(&reference)?)
                    }
                    OutcomeSourceDto::FirstOf(first_of) => {
                        SourceReference::FirstOf(parse_output_references(&first_of.sources)?)
                    }
                },
                on_failure: outcome.on_failure,
                on_infrastructure: outcome.on_infrastructure,
            }),
            None => None,
        };

        Some(WorkflowDocument {
            schema_version: self.schema_version,
            description: self.description,
            environment_passthrough: self.environment_passthrough,
            inputs,
            agent_profiles,
            steps,
            step_order,
            finalizers,
            finalizer_order,
            exports,
            outcomes: self.outcomes,
            outcome,
            name: self.name,
            version: self.version,
            subject: self.subject,
            root,
            derived_outputs: BTreeMap::new(),
        })
    }
}

impl StepDto {
    fn into_step(self) -> Option<StepDefinition> {
        let (body, control_dependencies, workspace, recovery, infrastructure_exit_codes) =
            match self {
                Self::Command {
                    body,
                    control_dependencies,
                    workspace,
                    recovery,
                    infrastructure_exit_codes,
                } => (
                    body.into_body()?,
                    control_dependencies,
                    workspace,
                    recovery,
                    infrastructure_exit_codes,
                ),
                Self::Agent {
                    body,
                    control_dependencies,
                    workspace,
                    recovery,
                } => (
                    body.into_body()?,
                    control_dependencies,
                    workspace,
                    recovery,
                    Vec::new(),
                ),
                Self::Workflow {
                    workflow,
                    inputs,
                    on,
                    for_each,
                } => (
                    NodeBody::Workflow(WorkflowNode {
                        workflow,
                        inputs: parse_references(inputs, parse_workflow_step_reference)?,
                        edges: on
                            .into_iter()
                            .map(|(outcome, target)| (outcome, target.into_target()))
                            .collect(),
                        for_each: match for_each {
                            Some(for_each) => Some(for_each.into_for_each()?),
                            None => None,
                        },
                    }),
                    Vec::new(),
                    None,
                    None,
                    Vec::new(),
                ),
            };
        let (workspace, workspace_rebuild, workspace_checkpoint) = match workspace {
            Some(workspace) => {
                let (mode, rebuild, checkpoint) = workspace.into_parts();
                (
                    Some(mode),
                    match rebuild {
                        Some(rebuild) => Some(rebuild.into_command()?),
                        None => None,
                    },
                    match checkpoint {
                        Some(checkpoint) => Some(checkpoint.into_command()?),
                        None => None,
                    },
                )
            }
            None => (None, None, None),
        };
        Some(StepDefinition {
            body,
            control_dependencies,
            workspace,
            workspace_rebuild,
            workspace_checkpoint,
            recovery: recovery.map(RecoveryDto::into_recovery),
            infrastructure_exit_codes,
        })
    }
}

impl FinalizerDto {
    fn into_finalizer(self) -> Option<FinalizerDefinition> {
        let (body, after, workspace, when) = match self {
            Self::Command {
                body,
                after,
                workspace,
                when,
            } => (body.into_body()?, after, workspace, when),
            Self::Agent {
                body,
                after,
                workspace,
                when,
            } => (body.into_body()?, after, workspace, when),
        };
        Some(FinalizerDefinition {
            body,
            after,
            workspace: workspace.map(|workspace| workspace.into_parts().0),
            when,
        })
    }
}

impl CommandNodeDto {
    fn into_body(self) -> Option<NodeBody> {
        Some(NodeBody::Command(CommandNode {
            common: self.common.into_common_node()?,
            inputs: self
                .inputs
                .into_iter()
                .map(|(name, binding)| {
                    let reference = match binding {
                        InputBindingDto::Reference(reference) => {
                            parse_value_reference(&reference.reference)
                        }
                        InputBindingDto::FirstOf(first_of) => parse_first_of(&first_of.sources),
                    };
                    reference.map(|reference| (name, reference))
                })
                .collect::<Option<_>>()?,
            argv: self.command.argv,
        }))
    }
}

impl AgentNodeDto {
    fn into_body(self) -> Option<NodeBody> {
        Some(NodeBody::Agent(AgentNode {
            common: self.common.into_common_node()?,
            agent: self.agent.into_agent()?,
        }))
    }
}

impl CommonNodeDto {
    fn into_common_node(self) -> Option<CommonNode> {
        let outputs = self
            .outputs
            .into_iter()
            .map(|(name, output)| output.into_output().map(|output| (name, output)))
            .collect::<Option<_>>()?;

        Some(CommonNode {
            failure_policy: self.failure_policy,
            condition: match self.condition {
                Some(condition) => Some(condition.into_predicate()?),
                None => None,
            },
            cwd: self.cwd,
            environment_passthrough: self.environment_passthrough,
            outputs,
        })
    }
}

impl ConditionPredicateDto {
    fn into_predicate(self) -> Option<ConditionPredicate> {
        match self {
            Self::All(value) => Some(ConditionPredicate::All(
                value
                    .all
                    .into_iter()
                    .map(Self::into_predicate)
                    .collect::<Option<_>>()?,
            )),
            Self::Any(value) => Some(ConditionPredicate::Any(
                value
                    .any
                    .into_iter()
                    .map(Self::into_predicate)
                    .collect::<Option<_>>()?,
            )),
            Self::Not(value) => Some(ConditionPredicate::Not(Box::new(
                value.not.into_predicate()?,
            ))),
            Self::Equals(value) => Some(ConditionPredicate::Equals(
                value
                    .equals
                    .map(ConditionOperandDto::into_operand)
                    .into_iter()
                    .collect::<Option<Vec<_>>>()?
                    .try_into()
                    .ok()?,
            )),
            Self::Exists(value) => Some(ConditionPredicate::Exists(ConditionSelector {
                reference: parse_value_reference(&value.exists.reference)?,
                pointer: value.exists.pointer,
            })),
            Self::Disposition(value) => Some(ConditionPredicate::Disposition {
                node: value.disposition.node,
                is: value.disposition.is,
            }),
        }
    }
}

impl ConditionOperandDto {
    fn into_operand(self) -> Option<ConditionOperand> {
        match self {
            Self::Reference(value) => Some(ConditionOperand::Reference {
                reference: parse_value_reference(&value.reference)?,
                pointer: value.pointer,
            }),
            Self::Literal(value) => Some(ConditionOperand::Literal(value.value)),
        }
    }
}

fn parse_references(
    references: BTreeMap<String, ReferenceDto>,
    parse: fn(&str) -> Option<ValueReference>,
) -> Option<BTreeMap<String, ValueReference>> {
    references
        .into_iter()
        .map(|(name, reference)| parse(&reference.reference).map(|reference| (name, reference)))
        .collect()
}

impl RecoveryDto {
    fn into_recovery(self) -> StepRecovery {
        StepRecovery {
            retries: self.retries,
            handler: self.handler.map(RecoveryHandlerDto::into_handler),
        }
    }
}

impl RecoveryHandlerDto {
    fn into_handler(self) -> RecoveryHandler {
        match self {
            Self::Command {
                command,
                cwd,
                environment_passthrough,
            } => RecoveryHandler::Command {
                argv: command.argv,
                cwd,
                environment_passthrough,
            },
            Self::Agent {
                profile,
                prompt,
                cwd,
                environment_passthrough,
            } => RecoveryHandler::Agent {
                profile,
                prompt,
                cwd,
                environment_passthrough,
            },
        }
    }
}

impl AgentProfileDto {
    /// Types each profile's native harness configuration, for the workflow and the
    /// replacement decoder alike. The structural schema already closes each config, so
    /// this refuses only what the schema refuses.
    pub(super) fn into_agent_profiles(
        profiles: BTreeMap<String, Self>,
    ) -> Option<BTreeMap<String, AgentProfile>> {
        profiles
            .into_iter()
            .map(|(name, profile)| {
                let harness = profile.harness.into_harness()?;
                Some((name, AgentProfile { harness }))
            })
            .collect()
    }
}

impl HarnessDto {
    fn into_harness(self) -> Option<ValidatedHarness> {
        match self {
            Self::Pi { config } => pi::resolve_config(&config).map(ValidatedHarness::Pi),
            Self::ClaudeCode { config } => {
                claude_code::resolve_config(&config).map(ValidatedHarness::ClaudeCode)
            }
            Self::Codex { config } => codex::resolve_config(&config).map(ValidatedHarness::Codex),
        }
    }
}

impl AgentDto {
    fn into_agent(self) -> Option<Agent> {
        Some(Agent {
            profile: self.profile,
            system_prompt: self.system_prompt,
            message: AgentMessage {
                text: message_sources(self.message.text)?,
                attachments: message_sources(self.message.attachments)?,
            },
        })
    }
}

fn message_sources(sources: Vec<MessageSourceDto>) -> Option<Vec<MessageSource>> {
    sources
        .into_iter()
        .map(|source| match source {
            MessageSourceDto::File { file } => Some(MessageSource::File { path: file }),
            MessageSourceDto::Reference { reference } => {
                parse_value_reference(&reference).map(MessageSource::Reference)
            }
            MessageSourceDto::FirstOf { sources } => {
                parse_first_of(&sources).map(MessageSource::Reference)
            }
        })
        .collect()
}

impl OutputDto {
    fn into_output(self) -> Option<Output> {
        match self {
            Self::Text {
                source: TextOutputSourceDto::Path,
                path: Some(path),
            } => Some(Output::TextPath { path }),
            Self::Text {
                source: TextOutputSourceDto::AgentResponse,
                path: None,
            } => Some(Output::TextAgentResponse),
            Self::Json {
                source: JsonOutputSourceDto::Path,
                path: Some(path),
                schema,
            } => Some(Output::JsonPath { path, schema }),
            Self::Json {
                source: JsonOutputSourceDto::AgentResult,
                path: None,
                schema,
            } => Some(Output::JsonAgentResult { schema }),
            Self::File {
                source: PathOutputSourceDto::Path,
                path,
                media_type,
            } => Some(Output::FilePath { path, media_type }),
            Self::GitBranch {
                source: WorkspaceOutputSourceDto::Workspace,
            } => Some(Output::GitBranchWorkspace),
            Self::Text { .. } | Self::Json { .. } => None,
        }
    }
}

fn parse_value_reference(reference: &str) -> Option<ValueReference> {
    if reference == "finalization.context" {
        return Some(ValueReference::FinalizationContext);
    }
    if let Some(name) = reference.strip_prefix("inputs.") {
        return Some(ValueReference::Input {
            name: name.to_owned(),
        });
    }

    parse_output_reference(reference).map(ValueReference::Output)
}

fn parse_workspace_rebuild_reference(reference: &str) -> Option<ValueReference> {
    if reference == "workspace.point" {
        return Some(ValueReference::WorkspacePoint);
    }
    parse_value_reference(reference)
}

/// The structural schema bounds the list and keeps its entries distinct output references.
fn parse_first_of(sources: &[String]) -> Option<ValueReference> {
    parse_output_references(sources).map(ValueReference::FirstOf)
}

fn parse_output_references(sources: &[String]) -> Option<Vec<OutputReference>> {
    sources
        .iter()
        .map(|source| parse_output_reference(source))
        .collect()
}

/// A `workflow` step's inputs also read the control that resolved a wait and the
/// answers recorded for the step, and the element a `forEach` step's child runs for;
/// the structural schema admits these forms nowhere else.
fn parse_workflow_step_reference(reference: &str) -> Option<ValueReference> {
    if reference == "controls.answers" {
        return Some(ValueReference::ControlsAnswers);
    }
    if reference == "item" {
        return Some(ValueReference::Item { field: None });
    }
    if let Some(field) = reference.strip_prefix("item.") {
        return useful_support::is_identifier(field).then(|| ValueReference::Item {
            field: Some(field.to_owned()),
        });
    }
    if let Some(field) = reference.strip_prefix("wait.") {
        return Some(ValueReference::Wait {
            field: field.to_owned(),
        });
    }
    parse_value_reference(reference)
}

fn parse_output_reference(reference: &str) -> Option<OutputReference> {
    let mut segments = reference.split('.');
    if segments.next() != Some("outputs") {
        return None;
    }
    let node = segments.next()?.to_owned();
    let output = segments.next()?.to_owned();
    if segments.next().is_some() {
        return None;
    }

    Some(OutputReference { node, output })
}
