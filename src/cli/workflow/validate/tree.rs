//! The tree form of `useful workflow validate DIR`: the tree's own document, valid or
//! invalid, exactly as `useful workflow definition publish` validates the tree it
//! publishes.

use std::collections::BTreeMap;
use std::io::{self, Write};
use std::path::Path;

use anyhow::Context;
use serde::Serialize;

use super::super::definition::report::{
    JsonTree, display, display_members, display_path, write_invalid, write_json,
};
use crate::exit_code::ExitCode;
use useful_execution::{
    BindingValue, BusyBehavior, Integration, IntegrationAs, IntegrationProvider, OwnerDeclaration,
    OwnerSource, PriorityDeclaration, SlackBlock, SlackTransition, StopBefore,
    TriggerControlAction, ValidatedTree, validate_workflow_tree,
};

/// Validates the tree `directory` holds and prints its report: exit 0 for a valid tree, 1 for
/// an invalid one.
pub(super) fn execute(directory: &Path, json: bool) -> super::super::super::CommandResult {
    let (result, exit_code) = match validate_workflow_tree(directory) {
        Ok(tree) => (
            if json {
                write_json(&valid_report(&tree), "workflow tree validation result")
            } else {
                write_human_valid(&tree)
            },
            ExitCode::Success,
        ),
        Err(diagnostics) => (
            write_invalid(super::COMMAND_NAME, directory, &diagnostics, json),
            ExitCode::GeneralFailure,
        ),
    };
    result.context("write workflow tree validation result")?;
    Ok(exit_code)
}

fn display_list(values: &[String]) -> String {
    if values.is_empty() {
        return "none".to_owned();
    }
    values
        .iter()
        .map(|value| display(value))
        .collect::<Vec<_>>()
        .join(", ")
}

fn write_human_valid(tree: &ValidatedTree) -> anyhow::Result<()> {
    let stdout = io::stdout();
    let mut stdout = stdout.lock();
    writeln!(stdout, "✓ Workflow tree is valid.")?;
    writeln!(stdout, "tree: {}", display_path(&tree.root))?;
    if let Some(name) = &tree.name {
        writeln!(stdout, "name: {}", display(name))?;
    }
    if let Some(version) = &tree.version {
        writeln!(stdout, "version: {}", display(version))?;
    }
    writeln!(
        stdout,
        "digest: {}:{}",
        tree.digest.algorithm.as_str(),
        tree.digest.value
    )?;
    writeln!(
        stdout,
        "workflow files: {}",
        display_list(&tree.workflow_files)
    )?;
    writeln!(stdout, "programs: {}", display_list(&tree.programs))?;
    writeln!(
        stdout,
        "required tools: {}",
        display_list(&tree.required_tools)
    )?;
    if !tree.required_integrations.is_empty() {
        writeln!(
            stdout,
            "integrations: {}",
            display_integrations(&tree.required_integrations)
        )?;
    }
    if !tree.required_secrets.is_empty() {
        let secrets = tree
            .required_secrets
            .iter()
            .map(|(key, side)| display_requirement(key, *side))
            .collect::<Vec<_>>()
            .join(", ");
        writeln!(stdout, "secrets: {secrets}")?;
    }
    writeln!(
        stdout,
        "triggers:{}",
        if tree.triggers.is_empty() {
            " none"
        } else {
            ""
        }
    )?;
    for (name, trigger) in &tree.triggers {
        let on = match (
            &trigger.source,
            &trigger.event,
            &trigger.schedule,
            &trigger.timezone,
            &trigger.definition,
        ) {
            (Some(source), Some(event), _, _, _) => {
                format!("on {} {}", display(source), display(event))
            }
            (_, _, Some(cron), Some(timezone), _) => {
                format!("\"{}\" {}", display(cron), display(timezone))
            }
            (_, _, _, _, Some(definition)) => format!(
                "on {} outcome {}",
                display(definition),
                display_list(&trigger.outcomes)
            ),
            _ => String::new(),
        };
        writeln!(
            stdout,
            "  {}: {} {on}",
            display(name),
            trigger.kind.as_str()
        )?;
        if let Some(condition) = &trigger.condition {
            writeln!(stdout, "    where: {}", display(condition))?;
        }
        if let Some(prefix) = &trigger.head_branch_prefix {
            writeln!(stdout, "    head branch prefix: {}", display(prefix))?;
        }
        if let Some(action) = &trigger.action {
            let action = match action {
                TriggerControlAction::Named(name) => display(name),
                TriggerControlAction::Conditional {
                    when,
                    then,
                    otherwise,
                } => format!(
                    "when {} then {} else {}",
                    display(when),
                    display(then),
                    display(otherwise)
                ),
            };
            writeln!(stdout, "    action: {action}")?;
        }
        if let Some(subject) = &trigger.subject {
            writeln!(stdout, "    subject: {}", display(subject))?;
        }
        if !trigger.inputs.is_empty() {
            let inputs = trigger
                .inputs
                .iter()
                .map(|(name, value)| format!("{} {}", display(name), display(value)))
                .collect::<Vec<_>>()
                .join(", ");
            writeln!(stdout, "    inputs: {inputs}")?;
        }
        if let Some(stop_before) = &trigger.stop_before {
            writeln!(
                stdout,
                "    stop before: labels {} prefix \"{}\"",
                display(&stop_before.labels),
                display(&stop_before.prefix)
            )?;
        }
        if let Some(owner) = &trigger.owner {
            writeln!(stdout, "    owner: {}", display_owner(owner))?;
        }
        if let Some(busy_behavior) = trigger.busy_behavior {
            writeln!(stdout, "    busy behavior: {}", busy_behavior.as_str())?;
        }
    }
    let integration_bindings = tree
        .required_integrations
        .iter()
        .flat_map(|(provider, integration)| {
            integration
                .bindings
                .iter()
                .map(move |(name, binding)| (provider, name, binding))
        })
        .collect::<Vec<_>>();
    writeln!(
        stdout,
        "bindings:{}",
        if tree.bindings.is_empty() && integration_bindings.is_empty() {
            " none"
        } else {
            ""
        }
    )?;
    for (key, binding) in &tree.bindings {
        let value = match &binding.default {
            None => "(required)".to_owned(),
            Some(BindingValue::Text(default)) => format!("(default \"{}\")", display(default)),
            Some(BindingValue::List(members)) => {
                format!("(default {})", display_members(members))
            }
        };
        writeln!(
            stdout,
            "  {}: {} {value}",
            display(key),
            binding.kind.as_str()
        )?;
    }
    for (provider, name, binding) in integration_bindings {
        let value = match &binding.default {
            None => "(required)".to_owned(),
            Some(default) => format!("(default \"{}\")", display(default)),
        };
        writeln!(
            stdout,
            "  {}.{}: {} {value}",
            display(provider.as_str()),
            display(name),
            display(&binding.kind)
        )?;
    }
    if let Some(slack) = &tree.slack {
        writeln!(stdout, "slack:")?;
        if let Some(channel) = &slack.channel {
            writeln!(stdout, "  channel: {}", display(&format!("${channel}")))?;
        }
        if !slack.on_step.is_empty() {
            writeln!(stdout, "  onStep:")?;
            for (step, hooks) in &slack.on_step {
                writeln!(stdout, "    {}:", display(step))?;
                for (transition, message) in hooks {
                    writeln!(
                        stdout,
                        "      {}: {}",
                        display(transition.as_str()),
                        display(message)
                    )?;
                }
            }
        }
    }
    if let Some(runner_loss) = &tree.runner_loss {
        let handling = runner_loss.handling.as_str();
        if let Some(after) = &runner_loss.after {
            writeln!(stdout, "runnerLoss: {handling} after {}", after.as_str())?;
        } else {
            writeln!(stdout, "runnerLoss: {handling}")?;
        }
    }
    Ok(())
}

/// Each provider id with its effective root side, such as `github as any, linear as org`.
fn display_integrations(integrations: &BTreeMap<IntegrationProvider, Integration>) -> String {
    integrations
        .iter()
        .map(|(provider, integration)| match integration.acting_as {
            Some(side) => display_requirement(provider.as_str(), side),
            None => display(provider.as_str()),
        })
        .collect::<Vec<_>>()
        .join(", ")
}

fn display_requirement(name: &str, side: IntegrationAs) -> String {
    let side = match side {
        IntegrationAs::Member => "member",
        IntegrationAs::Org => "org",
        IntegrationAs::Any => "any",
    };
    format!("{} as {side}", display(name))
}

/// `from` and any filters: `event.issue.assignee, event.issue.creator only $included`.
fn display_owner(owner: &OwnerDeclaration) -> String {
    let mut text = match &owner.from {
        OwnerSource::Event(value) | OwnerSource::Binding(value) => display(value),
        OwnerSource::Events(values) => display_list(values),
    };
    for (name, filter) in [("only", &owner.only), ("except", &owner.except)] {
        if let Some(filter) = filter {
            text.push_str(&format!(" {name} {}", display(filter)));
        }
    }
    text
}

fn valid_report(tree: &ValidatedTree) -> JsonReport<'_> {
    JsonReport {
        schema_version: 1,
        command: super::COMMAND_NAME,
        tree: JsonTree::new(&tree.root),
        outcome: "valid",
        name: tree.name.as_deref(),
        version: tree.version.as_deref(),
        digest: JsonDigest {
            algorithm: tree.digest.algorithm.as_str(),
            value: &tree.digest.value,
        },
        files: tree.files.keys().map(String::as_str).collect(),
        workflow_files: &tree.workflow_files,
        programs: &tree.programs,
        requires_tools: &tree.required_tools,
        requires_integrations: tree
            .required_integrations
            .iter()
            .map(|(provider, integration)| {
                (
                    provider.as_str(),
                    JsonIntegration {
                        acting_as: integration.acting_as,
                        repositories: &integration.repositories,
                        bindings: integration
                            .bindings
                            .iter()
                            .map(|(name, binding)| {
                                (
                                    name.as_str(),
                                    JsonBinding::new(&binding.kind, binding.default.as_deref()),
                                )
                            })
                            .collect(),
                    },
                )
            })
            .collect(),
        requires_secrets: tree
            .required_secrets
            .iter()
            .map(|(key, &acting_as)| (key.as_str(), JsonSecret { acting_as }))
            .collect(),
        triggers: tree
            .triggers
            .iter()
            .map(|(name, trigger)| {
                (
                    name.as_str(),
                    JsonTrigger {
                        kind: trigger.kind.as_str(),
                        source: trigger.source.as_deref(),
                        event: trigger.event.as_deref(),
                        condition: trigger.condition.as_deref(),
                        head_branch_prefix: trigger.head_branch_prefix.as_deref(),
                        action: trigger.action.as_ref().map(JsonControlAction::from),
                        schedule: trigger.schedule.as_deref(),
                        timezone: trigger.timezone.as_deref(),
                        definition: trigger.definition.as_deref(),
                        outcomes: &trigger.outcomes,
                        subject: trigger.subject.as_deref(),
                        inputs: &trigger.inputs,
                        stop_before: trigger.stop_before.as_ref(),
                        priority: trigger.priority.as_ref(),
                        owner: trigger.owner.as_ref(),
                        busy_behavior: trigger.busy_behavior.map(BusyBehavior::as_str),
                    },
                )
            })
            .collect(),
        bindings: tree
            .bindings
            .iter()
            .map(|(key, binding)| {
                (
                    key.as_str(),
                    JsonBinding::new(binding.kind.as_str(), binding.default.as_ref()),
                )
            })
            .collect(),
        slack: tree.slack.as_ref().map(JsonSlack::from),
        runner_loss: tree.runner_loss.as_ref().map(|runner_loss| JsonRunnerLoss {
            handling: runner_loss.handling.as_str(),
            after_seconds: runner_loss.after.as_ref().map(|after| after.seconds()),
        }),
    }
}

/// `outcome` `valid`; an invalid tree is `report::write_invalid`'s.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct JsonReport<'a> {
    schema_version: u8,
    command: &'static str,
    tree: JsonTree,
    outcome: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    version: Option<&'a str>,
    digest: JsonDigest<'a>,
    /// The paths the digest covers, in bytewise order; excluded files are not among them.
    files: Vec<&'a str>,
    workflow_files: &'a [String],
    programs: &'a [String],
    requires_tools: &'a [String],
    /// Provider id to `{as, bindings?}` in bytewise order, absent when the root declares none.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    requires_integrations: BTreeMap<&'a str, JsonIntegration<'a>>,
    /// Secret key to `{as}` in bytewise order, absent when the root declares none.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    requires_secrets: BTreeMap<&'a str, JsonSecret>,
    triggers: BTreeMap<&'a str, JsonTrigger<'a>>,
    bindings: BTreeMap<&'a str, JsonBinding<'a, BindingValue>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    slack: Option<JsonSlack<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    runner_loss: Option<JsonRunnerLoss>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct JsonRunnerLoss {
    handling: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    after_seconds: Option<u64>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct JsonSlack<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    channel: Option<String>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    on_step: BTreeMap<&'a str, BTreeMap<SlackTransition, JsonSlackHook<'a>>>,
}

impl<'a> From<&'a SlackBlock> for JsonSlack<'a> {
    fn from(slack: &'a SlackBlock) -> Self {
        Self {
            channel: slack.channel.as_ref().map(|key| format!("${key}")),
            on_step: slack
                .on_step
                .iter()
                .map(|(step, hooks)| {
                    let hooks = hooks
                        .iter()
                        .map(|(transition, message)| (*transition, JsonSlackHook { message }))
                        .collect();
                    (step.as_str(), hooks)
                })
                .collect(),
        }
    }
}

#[derive(Serialize)]
struct JsonSlackHook<'a> {
    message: &'a str,
}

/// A declared integration's effective root side, bindings by name and repositories in order.
#[derive(Serialize)]
struct JsonIntegration<'a> {
    #[serde(rename = "as", skip_serializing_if = "Option::is_none")]
    acting_as: Option<IntegrationAs>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    bindings: BTreeMap<&'a str, JsonBinding<'a, str>>,
    #[serde(skip_serializing_if = "<[String]>::is_empty")]
    repositories: &'a [String],
}

#[derive(Serialize)]
struct JsonSecret {
    #[serde(rename = "as")]
    acting_as: IntegrationAs,
}

#[derive(Serialize)]
struct JsonDigest<'a> {
    algorithm: &'static str,
    value: &'a str,
}

#[derive(Serialize)]
#[serde(untagged)]
enum JsonControlAction<'a> {
    Named {
        name: &'a str,
    },
    Conditional {
        when: &'a str,
        then: &'a str,
        #[serde(rename = "else")]
        otherwise: &'a str,
    },
}

impl<'a> From<&'a TriggerControlAction> for JsonControlAction<'a> {
    fn from(action: &'a TriggerControlAction) -> Self {
        match action {
            TriggerControlAction::Named(name) => Self::Named { name },
            TriggerControlAction::Conditional {
                when,
                then,
                otherwise,
            } => Self::Conditional {
                when,
                then,
                otherwise,
            },
        }
    }
}

/// A provider trigger's `source`, `event`, `where` and `headBranchPrefix`, a control's `action`, a
/// schedule's `schedule` and `timezone`, or a definition trigger's `definition` and `outcomes`, then a start trigger's
/// `subject`, `inputs` (input name to the value as written), `stopBefore`, `priority`, `owner` as
/// `{from, only?, except?}` and `busyBehavior` as written, absent when undeclared.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct JsonTrigger<'a> {
    kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    source: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    event: Option<&'a str>,
    #[serde(rename = "where", skip_serializing_if = "Option::is_none")]
    condition: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    head_branch_prefix: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    action: Option<JsonControlAction<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    schedule: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    timezone: Option<&'a str>,
    /// A definition trigger's binding reference as written.
    #[serde(skip_serializing_if = "Option::is_none")]
    definition: Option<&'a str>,
    /// A definition trigger's outcome names in the order written.
    #[serde(skip_serializing_if = "<[String]>::is_empty")]
    outcomes: &'a [String],
    #[serde(skip_serializing_if = "Option::is_none")]
    subject: Option<&'a str>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    inputs: &'a BTreeMap<String, String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    stop_before: Option<&'a StopBefore>,
    #[serde(skip_serializing_if = "Option::is_none")]
    priority: Option<&'a PriorityDeclaration>,
    #[serde(skip_serializing_if = "Option::is_none")]
    owner: Option<&'a OwnerDeclaration>,
    #[serde(skip_serializing_if = "Option::is_none")]
    busy_behavior: Option<&'static str>,
}

/// A flat or an integration binding, `required` exactly when it has no default.
#[derive(Serialize)]
struct JsonBinding<'a, DefaultValue: ?Sized> {
    kind: &'a str,
    /// As declared: a string, or for a flat `members` binding an array.
    #[serde(skip_serializing_if = "Option::is_none")]
    default: Option<&'a DefaultValue>,
    required: bool,
}

impl<'a, DefaultValue: ?Sized> JsonBinding<'a, DefaultValue> {
    fn new(kind: &'a str, default: Option<&'a DefaultValue>) -> Self {
        Self {
            kind,
            default,
            required: default.is_none(),
        }
    }
}
