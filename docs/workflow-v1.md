# Workflow V1 authoring reference

Reference ID: `useful.workflow.v1.authoring`

Language version: `1`

Authoring guide: <https://docs.usefulmachinery.com/agent/workflow-authoring.md>

Full language reference: <https://docs.usefulmachinery.com/reference/workflow-v1.md>

Raw schema: <https://docs.usefulmachinery.com/schemas/workflow-v1.schema.json>

Embedded in `useful`: Workflow V1 authoring and validation, not execution or
repository changes.

## Authoring loop

1. Inspect the repository read-only. Find its instructions, state, conventions,
   supported CLI, workflow source root and YAML path.
2. Propose the files, graph, harness configurations, outputs, exports, recovery,
   finalizers and exact validation command for approval.
3. Recheck destinations and write the approved YAML and its referenced assets together.
   Preserve existing files and report collisions.
4. Run `workflow validate --json` with the explicit source root and workflow path.
   Report the outcome, graph, outputs, exports and finalizers, then stop.

## Mental model

- A definition is one closed YAML 1.2 document with `schemaVersion: 1`. Unknown fields,
  kinds, references, and enum values are invalid.
- The source root bounds validation and holds the YAML and retained static files:
  `--source-root`, or the YAML's Git repository root when `workflow validate` gets none.
- The root workflow starts in the execution root. A child inherits the current workspace.
- Ordinary steps form a DAG. After all ordinary steps are terminal, matching finalizers
  form a second DAG. A workflow whose steps run child workflows is instead walked along
  the edges its steps declare (see [Child workflows and edges](#child-workflows-and-edges)).
- References carry typed values and infer data dependencies. They do not interpolate
  text, read files implicitly, or grant authority.
- Definition validation resolves source bytes and checks the contract. It does not run
  nodes, inspect credentials, contact providers, or prove harness/model availability.

## Core document and graph

| Root field | Required | Meaning |
| --- | --- | --- |
| `schemaVersion` | yes | Integer `1`. |
| `description` | no | Human metadata with no execution effect. |
| `name` | no | Identifier naming a tree's definition; not a run identity. |
| `version` | no | Label for people, 1 to 64 characters. |
| `subject` | no | Root only: the declared `text` input naming the run's subject. |
| `inputs` | no | Named Text, JSON, File, or attachments; optional JSON schema or exact File media type; may be `optional` or carry a `default`. |
| `environmentPassthrough` | no | Host variable names forwarded to nodes; a node may narrow them. |
| `agentProfiles` | no | Workflow-local harness configurations. |
| `steps` | yes | At least one ordinary `cmd`, `agent`, or `workflow` node. |
| `finalizers` | no | Nodes considered after the ordinary phase. |
| `exports` | no | Stable names selecting declared outputs. |
| `outcomes`, `outcome` | no | Declared run outcome names and the `text` output that chooses one; declared together. |
| `programs`, `exclude`, `requires`, `bindings`, `triggers`, `mirror`, `slack`, `runnerLoss` | no | Root only, except the stage `requires` override below. Program directories, digest excludes, host requirements, integrations and secrets, `{kind, default?}` bindings (including `definition` and `slack.channel`), triggers on Linear issue events, GitHub `push` or definition outcomes, Linear writes, Slack step hooks, and runner loss handling. |
| `startingWorkspace` | no | Root only. See [Workspace rebuilds](#workspace-rebuilds). |

Identifiers match `^[a-z][A-Za-z0-9]*$` and are at most 64 characters. Step and
finalizer IDs share a namespace. V1 rejects duplicate or non-string keys, anchors,
aliases, merge keys, custom tags, multiple documents, `%YAML`, unknown directives and floats.
Each file is at most 1 MiB and 100 levels deep.

The root's `slack` block holds `channel: $key` (a `slack.channel` binding), `onStep` or
both. `onStep` maps root step or finalizer IDs to `{message}` hooks keyed by `started`,
`succeeded`, `failed`, `skipped`, `cancelled`, `blocked` or `notRun`. Messages have
1 to 2,000 characters and accept `{{run.url}}`, `{{run.id}}` and `{{step}}`.

Root `requires` needs at least one of `tools`, `check`, `as`, `integrations`, or
`secrets`. Integration IDs are `github`, `gitlab.com`, `linear`, `claude_code`, and
`codex`. `requires.secrets` maps 1 to 64 keys to `{as?}` entries. Each key matches
`^[A-Za-z_][A-Za-z0-9_]{0,63}$`. Its file partner is the key followed by `_FILE`.
Protected names such as `PATH` or `GIT_ASKPASS` fail with `secret_key_protected`.
Listing a key and its file partner fails with `secret_file_partner_clash`. `GITHUB_TOKEN`
is a valid key. The side comes from the entry's `as`, then `requires.as`, then `any`.
`any` admits every side. `member` and `org` admit only themselves.

A stage inherits its caller's requirement (the root's if uncalled). Stage `requires`
accepts only `as`, `integrations`, and `secrets`. Listing providers or secrets keeps
only the entries listed for that kind. Omitting either map keeps all of that kind from
the parent. Each side comes from the entry's `as`, the stage's `requires.as`, then the
parent's side. Tree validation and publication refuse entries absent from the parent
(`integration_undeclared` or `secret_undeclared`) and sides the parent disallows
(`integration_side_widened` or `secret_side_widened`).

Bindings take `{kind, default?}` with text defaults (`team` or `state` for `linear`,
`repository` for `github`). Reference `$<id>.<name>` or use the bare ID as a trigger source.
Flat bindings sharing an integration's ID or binding name fail with
`binding_declared_twice`. Nest `--bindings` values by ID (`{"linear": {"team": "AUTO"}}`).

Each file gives steps, finalizers, and recovery handlers its integration variables.
Dropped providers' names stay unset in that subtree despite `environmentPassthrough`.
Missing values stay unset. Names are `GH_TOKEN`, `GITLAB_TOKEN`,
`USEFUL_LINEAR_ACCESS_TOKEN` (each with a `_FILE` twin), plus `CLAUDE_CONFIG_DIR` (a
runner sign-in), `CLAUDE_CODE_OAUTH_TOKEN`, `ANTHROPIC_API_KEY`, and `CODEX_HOME`. By
default, admitted Cloud credentials and sign-ins override the runner's own. Mode `host`
uses host credentials; `cloud` offers admitted Cloud credentials, sign-ins and declared
cloud provider credentials. Cloud issues tokens by `as`: member, then org if refused for
`any`.
`useful workflow doctor` lists integration and secret requirements. `useful workflow run show`
lists their sources.

Nodes receive required secret keys and file partners regardless of `environmentPassthrough`.
Dropped keys stay out of the subtree unless a required provider supplies the name. Admission
strips runner-private values such as `GITHUB_TOKEN` from the launching environment. Outside
`host` mode, a runner offers a stored secret under its key and `_FILE` partner ahead of
provider values. An unset mode allows host values to fill remaining names.
Declare `MERGIFY_TOKEN`, `BUILDKITE_API_TOKEN`, or `CLOUDFLARE_API_TOKEN` under
`requires.secrets` for those services.

Admission probes `tools` alone. `useful workflow run resume` runs `check: {argv: [host-check]}`
only for host waits. The bare program name resolves via `programs` and `PATH`.

```yaml
requires:
  as: member
  integrations:
    linear:
      as: org
      bindings:
        team: {kind: team}
        done: {kind: state, default: Done}
    github: {}
    claude_code: {}
  secrets:
    DEPLOY_KEY: {as: org}
    SIGNING_KEY: {}
```

Execution inherits only `PATH`, `HOME`, `USER`, `LOGNAME`, `LANG`, `LC_ALL`, `LC_CTYPE`,
`TERM`, and `TMPDIR` from the launching process. Add others at the root:
`environmentPassthrough: [MY_TOKEN]`. Names are unique shell variables; missing ones
are unset. `USEFUL_*`, `SCHERZO_*`, and Git, SSH, and GitHub credential/helper names cannot
be passed, except `GH_TOKEN`, `USEFUL_LINEAR_ACCESS_TOKEN`, and `USEFUL_LINEAR_ACCESS_TOKEN_FILE`;
a runner's own value wins over a credential's. The engine injects source revision metadata. A
step, finalizer, or recovery handler may list root names in `environmentPassthrough`
(else `environment_passthrough_undeclared`) to get only those, `[]` for none; a handler
without one gets its step's. Guard and recovery scratch use `TMPDIR` when set, else the
system temporary directory; the guard's launch manifest records no environment values.

Ordinary `cmd` and `agent` steps accept `failurePolicy` (`required` by default or
`advisory`), `recovery`, `dependsOn`, `cwd`, `workspace`, `outputs`, and
`environmentPassthrough`. `recovery.retries` is 1 through 10. Omit `handler` for an
immediate unchanged target recheck, or name one closed command handler or fresh-agent
handler with an existing profile and retained prompt. A command handler
reads the bounded private Recovery Context Schema 1 path from `USEFUL_RECOVERY_CONTEXT` and
writes exactly one closed, at-most-16-KiB `recheck`, `gave_up` or `infrastructure`
decision document to the fresh private `USEFUL_RECOVERY_RESULT` path. An agent handler's
profile and compatible installed harness are admission and runner-placement requirements
even when recovery never activates. An ordinary `cmd` step may also list
`infrastructureExitCodes`, 1 to 16 distinct exit codes from 1 to 255, with or without
`recovery`: an execution that exits with one fails classified `infrastructure`, the host's
failure, and starts no recovery round.

`workspace` accepts a mode string or `{type}`. `new` and `none` start empty under
`workspaces/<step>/`. `new` establishes a workspace. `none` passes on its lineage.
`write` (default) and `read` inherit their dependencies' shared workspace or the
starting workspace. Count body and condition references and `firstOf` as dependencies.
Resolve `workspace_ambiguous` with `dependsOn`. No dependent relies on a read's edits.
A missing workspace fails at `start` with `working_directory_unavailable`. Replay uses
needed writers and starting files, keeping eligible results. Handlers, rechecks and
the next sequential stage use the current workspace.

`cwd` on `new` gives `new_workspace_cwd`, on `none` gives `none_workspace_cwd`.
A `git_branch` output on `none` or in an established workspace gives
`established_workspace_git_branch`. Other values and `workspace` on a `workflow`
step or handler give `invalid_workflow_structure`.

- `dependsOn` lists unique ordinary steps for control ordering.
- A step body's `outputs.<step>.<output>` reference infers a direct data edge.
  `dependsOn` can also list the producer, keeping both origins.
- The graph must be acyclic. Inputs and exports create no edges.
- A required failure stops new ordinary starts and fails the ordinary outcome. An
  advisory failure remains visible, permits control-only dependents, and does not fail
  the workflow by itself.
- A required node cannot consume an advisory node's output. Advisory nodes cannot be
  export sources.
- A recovery handler is not a node and has no inputs, outputs, dependencies, failure
  policy, or nested recovery. Only terminal target success commits outputs; finalizers
  cannot declare recovery and wait for ordinary recovery quiescence.
- Rechecks and handlers are fresh physical invocations in the same workspace.
  `gave_up`, `infrastructure` or handler failure stops recovery. `infrastructure` ends
  recovery as `gave_up` does and says that the failure was the host's: no change to the
  workspace repairs it. Recovery has no condition-specific retry, delay/backoff, handler
  retry, capture-only retry, rollback, or session continuation.
- Recovery effects are at-least-once. Authors supply stable domain idempotency keys
  through existing explicit inputs or admitted environment, not Useful Machinery lifecycle IDs.

### Workspace rebuilds

Continuation tries `rebuild` before replay. Give it `argv` in the root's
`startingWorkspace` or a `cmd` or `agent` workspace with `type: new`.
See [when it runs, bindings and refusals](https://docs.usefulmachinery.com/reference/workflow-v1.md#workspace-rebuilds).

## Provider tokens from credentials

Declare GitHub, GitLab.com or Linear in `requires.integrations`, or pass its variables
through `environmentPassthrough` where allowed. The Cloud member side uses the run actor's
OAuth credential when authorized for the runner. GitHub's org side uses the repository's
App installation when authorized for the run. See the full language reference for
authorization and refresh timing. The variable is fixed when the step starts. Long steps
reread the token file, which the runner updates on refresh and removes if authorization
ends or requires reconnection. For GitHub with Git:

```sh
git -c credential.helper= \
  -c 'credential.helper=!f() { echo username=x-access-token; echo "password=$(cat "$GH_TOKEN_FILE")"; }; f' \
  clone https://github.com/OWNER/REPO.git
```

## Conditional steps and finalizers

A node `condition` uses `all`, `any`, `not`, `equals`, `exists`, or `disposition`.
Values include named Text/JSON inputs and outputs, finalizer context, or terminal
dispositions. Equality never coerces kinds; JSON Pointer follows RFC 6901.

Resolution retains every referenced output and disposition in the static graph, even if
evaluation short-circuits. Evaluation occurs at most once before body readiness. True
proceeds; false commits terminal `skipped` with value-free `condition_false` evidence.
Unavailable condition data blocks its gate; unavailable body data after true blocks the
body gate. An evaluated missing Pointer fails in phase `condition` with code
`json_pointer_missing`; a skipped export is unavailable as `source_skipped`.

Limits: depth 16; 256 nodes per condition; 64 children per `all` or `any`; 4,096 nodes per
workflow; and 1,024 exact prerequisite descriptors per node. A condition cannot read files,
environment, credentials, logs, diagnostics, providers, clocks, randomness, or mutable
source.

A command uses a nonempty argument vector:

```yaml
steps:
  check:
    kind: cmd
    cwd: packages/api
    command:
      argv: ["./scripts/check.sh", "--unit"]
```

The vector is passed directly to the operating system. There is no shell parsing,
interpolation, glob expansion, redirection, pipeline construction, or implicit shell.
Put complex shell behavior in a repository-owned script. Commands alone accept named
`inputs`; each bound value is materialized under the run-time `USEFUL_STEP_INPUTS`
directory with a `manifest.json`.

## Paths and references

Validation receives the source root through `--source-root`. The selected workflow path
must resolve inside it.

| Field | Base and rule |
| --- | --- |
| `agent.systemPrompt` or recovery-agent `handler.prompt` | YAML directory; retained UTF-8 file inside the source root. |
| Message `{ file: ... }` | YAML directory; retained file inside the source root; text files are UTF-8. |
| JSON output `schema` | YAML directory; retained, self-contained Draft 2020-12 schema inside the source root. |
| Node `cwd` | Step's workspace root (default). No `..`. |
| Path output `path` | Step's workspace root, even with `cwd`. No `..`. |

Static paths may use `..` only when normalization and symbolic-link resolution remain
inside the source root. Runtime paths may not use parent traversal. Static source bytes
are pinned during validation and are not reread from mutable workflow source at run time.

A reference object contains exactly one `ref` field:

```yaml
inputs:
  plan:
    ref: outputs.plan.result
```

| Reference | Type and availability |
| --- | --- |
| `inputs.<name>` | The exact required declared Text, JSON, File, or attachment-collection value. |
| `outputs.<node>.<output>` | The declared output's exact type. |
| `finalization.context` | Engine-owned JSON; finalizer command input, agent attachment, or condition only. Context schema version 2 contains stable run/attempt IDs and bounded classified failed/blocked ordinary-step facts; unavailable diagnostics are null, not inferred. Resuming an attempt retains identity; retry/continuation uses a new attempt ID. |

In a `cmd` step's `inputs` or an ordinary agent step's `message.text` or
`message.attachments` an entry may be
`{ firstOf: [outputs.a.out, outputs.b.out] }`: 2 to 16 distinct output references, each
checked as a `ref` there. The step waits until every named step is terminal, passes over
skipped ones and takes the first that succeeded; any other ending of a named step, or all
skipped, blocks it. Sources share one kind, JSON sources one `schema` path and file
sources one `mediaType`. An entry after one naming the same step, or a step without a
`condition`, is unreachable and refused. Exports and `outcome.from` also accept
`firstOf`; nothing else does.

Nodes reference inputs and ordinary outputs; finalizers may also reference finalizer
outputs and `finalization.context`. Inputs add no edges. Conditions admit only Text/JSON
values. An input is required unless `optional: true` or defaulted. A JSON default string
is a path relative to the workflow file, any other value a literal; a Text default is
text. Never both; File inputs take neither. Supplied empties are explicit values. Files require a supplied
valid media type. Its parameter separators are only space or tab, and parameter values
permit Unicode but not `;`, U+0000 through U+001F, or U+007F. A declared `mediaType`
matches exactly—no normalization, inference, wildcards, or sniffing. Exports reference
only outputs. Types never convert.

## Agent profiles

Agent nodes select one root profile. Inline harness definitions and fallback profiles
are invalid.

| Harness `kind` | Runtime profile | Required native config |
| --- | --- | --- |
| `pi` | PiJsonV1 | Nonempty `model`; `thinking`: `off`, `minimal`, `low`, `medium`, `high`, `xhigh`, or `max`. |
| `claude_code` | ClaudeCodeStreamJsonV1 | Nonempty `model`; `effort`: `low`, `medium`, `high`, `xhigh`, or `max`. |
| `codex` | CodexAppServerV1 | Nonempty `model` and nonempty native `effort`. |

Each config is closed. Do not guess a model, translate effort values between harnesses,
or add a fallback. Every agent node starts a fresh harness process, session, and
conversation.

Claude Code retains native transcripts for diagnosis. Session links live under
`CLAUDE_CONFIG_DIR` (default `$HOME/.claude`). The runner preserves existing entries and
removes only unchanged links it created, after the process tree stops. Missing or empty
transcripts raise a warning.

```yaml
inputs:
  request:
    kind: text
  updates:
    kind: attachments

agentProfiles:
  coding:
    harness:
      kind: pi
      config:
        model: provider/model
        thinking: high

steps:
  review:
    kind: agent
    agent:
      profile: coding
      systemPrompt: ../prompts/review-system.md
      message:
        text:
          - file: ../prompts/review-request.md
          - ref: inputs.request
        attachments:
          - ref: inputs.updates
    outputs:
      response:
        kind: text
        from: agent_response
```

`profile`, `systemPrompt`, and nonempty `message.text` are required. Text entries are
ordered and joined with two newlines. Attachments preserve order and type. Profile
validation checks syntax only; it does not install a harness or query a provider.

## Outputs and finalizers

| Semantic `kind` | Acquisition `from` | Producer | Required fields |
| --- | --- | --- | --- |
| `text` | `path` | command or agent | `path` |
| `text` | `agent_response` | agent | none |
| `json` | `path` | command or agent | `path`, `schema` |
| `json` | `agent_result` | agent | `schema` |
| `file` | `path` | command or agent | `path`, `mediaType` |
| `git_branch` | `workspace` | command or agent | none |

Every output contains both discriminators and matches exactly one row. A node may declare
any number of distinct paths, at most one native agent source, and at most one workspace
source. Commands cannot use native agent sources. Every JSON schema must be a
self-contained UTF-8 JSON Schema Draft 2020-12 document with this root dialect:

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema"
}
```

That `$schema` belongs in the separate result-schema JSON file. Do not add a root
`$schema` property to workflow YAML; the closed workflow root rejects it.

`exports` gives stable names to outputs without conversion. Export sources must be
required nodes. A finalizer export also requires `succeeded` in that finalizer's trigger
set. A `firstOf` export, which keeps `presentation`, lists outputs of required ordinary
`cmd` or `agent` steps, never `git_branch`. It is available with the first that succeeded
when the rest succeeded or skipped; otherwise unavailable with the reason of the first
that neither succeeded nor skipped, or `source_skipped` if all skipped.

`outcomes` lists 1 to 64 distinct names a run may end with. Each name
matches `^[a-z][a-z0-9_]*$`, has at most 64 characters, and is not one of the engine
outcomes `withdrawn`, `canceled`, or `superseded`. `outcome` names where the choice comes
from: `from` is an `outputs.<step>.<output>` reference or a `firstOf` and `onFailure` is
the name a failed run takes. Declare both keys or neither; `onFailure` must be one of `outcomes`
(else `invalid_outcome_declaration`). Each source must be a declared `text`
output of a required ordinary step, without a `condition` unless in a `firstOf` (else
`invalid_outcome_source`). A `firstOf` gives the text of the first that succeeded, or
`onFailure` if all skipped. An optional `onInfrastructure`, also one of `outcomes` and
possibly equal to `onFailure`, is the name a failed run takes instead when its failing step
was the host's: one whose `failureClass` is `infrastructure`. Without the declaration a
workflow has the implicit outcomes `succeeded` and `failed`.

```yaml
outcomes: [planned, blocked, failed, host_failed]
outcome:
  from: outputs.decide.verdict
  onFailure: failed
  onInfrastructure: host_failed
```

Finalizers replace ordinary `dependsOn` with:

- `when`: a nonempty unique set of `succeeded`, `failed`, and/or `cancelled`; omission
  selects all three ordinary outcomes.
- `after`: unique finalizer IDs that must become terminal first.

Finalizers follow the workspace rules above with `after` in place of `dependsOn`.
An omitted declaration or a `read` or `write` finalizer with no prerequisites uses the
workflow's starting workspace, or the current workspace after an edge-scheduled workflow's last stage.

Finalizer output references infer edges within the finalizer DAG. A consumer's `when`
set must be a subset of a referenced finalizer producer's set. A required finalizer
issue turns an ordinary success into failure; advisory finalizer issues stay visible but
do not replace the ordinary outcome.

## Child workflows and edges

A step of `kind: workflow` runs another workflow file of the same tree as a child run
and routes on the outcome the child ends with. It accepts exactly `workflow`, `inputs`,
`on` and `forEach`.

```yaml
outcomes: [landed, failed]
steps:
  design:
    kind: workflow
    workflow: design.yaml
    inputs:
      ticket:
        ref: inputs.ticket
    on:
      planned: build
      blocked: exit.failed
      failed: exit.failed
  build:
    kind: workflow
    workflow: build.yaml
    inputs:
      plan:
        ref: outputs.design.plan
    on:
      built: exit.landed
      failed: exit.failed
```

- `workflow` names a `.yaml` or `.yml` file directly under the source root, other than
  `workflow.yaml` and the file itself (`child_workflow_not_in_tree`); an unreadable file
  is `child_workflow_unavailable`. The child is validated as its own workflow file and a
  failure there is `child_workflow_invalid`, whose remedy names the child's own code and
  location. A child declares `workflow` steps only as a nested workflow (below) and may
  not carry `name`, `version`, `subject`, or a root-only block
  (`child_workflow_root_blocks`), except a `requires` without `tools` or `check`, whose
  integrations and secrets are judged against the parent workflow during tree validation.
  The child file and the static files it names join the parent's closure and digest.
  These step failures are at location `step_workflow`.
- `inputs` maps the child's input names to references of the parent's inputs or of an
  earlier step's outputs. Every child input that is neither optional nor defaulted must
  be mapped (`child_input_missing`), only declared names may be mapped
  (`child_input_undeclared`), kinds must match (`child_input_type_mismatch`), and a child
  `file` or `attachments` input cannot be mapped (`child_input_unsupported`). These
  failures are at location `step_input`.
- In a `workflow` step's `inputs`, `wait.<field>` is `text` from the control or
  recorded Cloud event payload that resolved a wait targeting this step via `then`
  or `onHandBack`. `controls.answers` is `json` containing the recorded answers for
  an `answer` wait whose `then` targets this step. Either value may be absent at
  start, so the mapped child input must be optional or defaulted
  (`control_reference_requires_optional` at `step_input`) and match the reference's
  kind. `cmd` and `agent` steps accept neither reference.
- On a `forEach` step, `inputs` may also reference `item`, the element, or
  `item.<field>`, a top-level field of an object element. Either takes the kind of the
  `text` or `json` child input it maps onto; a `text` input needs a JSON string, checked
  when the step starts. Without `forEach` it is `item_reference_requires_for_each`.
- The step declares no `outputs`. Its outputs are the child's `text` and `json` exports
  with their types, plus the `text` output `outcome`, the child's recorded outcome. A
  child may not export `outcome` (`child_export_reserved`). Other names, including a
  child's `file` or `git_branch` exports, fail `unknown_output` where they are referenced.
- `on` maps each of the child's outcomes (its `outcomes`, or `succeeded` and `failed`) to
  one target: a step ID, `exit.<outcome>` naming one of this workflow's outcomes
  (`succeeded` or `failed` when it declares none), a limited edge, a host wait, or a wait
  `{wait: answer|approval|repair|external, then: <target>}`. These waits default to
  `runner: keep`. Use `runner: release` to allow Cloud to release the runner.
  Host waits forbid `runner`.
  An `approval` wait also names `onHandBack: <step>`, the step a hand-back continues at
  (`wait_hand_back_required` without it); any other wait may not
  (`wait_hand_back_unsupported`). Validation reports `edge_outcome_undeclared`,
  `edge_outcome_missing`, `edge_target_unknown`, `edge_exit_undeclared`,
  `edge_limit_target_invalid`, `wait_rule_required`, `wait_rule_unsupported`,
  `wait_rule_invalid`, `wait_rule_reference_invalid`, `wait_host_target_invalid` and
  `wait_limit_required` at location `step_edge`, which names the step and the outcome. A
  wait's `then` and `onHandBack` are checked as targets; a step reached only through one
  of them, through a limited edge's `then` or `else`, or through a host wait's `else`, is
  reachable.
- A step target may be a later step, which starts in the same attempt, or the step
  itself or an earlier step, from which the run continues in a new attempt.
- A limited edge `{then: <step>, limit: <1..64>, else: <target>}` takes `then` while the
  run has taken it fewer than `limit` times, then `else`: a step ID, an exit or a wait,
  never another limited edge nor a host wait. An exit as `then` is
  `edge_limit_target_invalid`, and a `limit` on any other wait is structurally invalid.
- A host wait `{wait: host, then: <step>, limit: <1..64>, else: <target>}` waits for the
  run's host while the run has entered it fewer than `limit` times, then takes `else`: a
  step ID, an exit or a wait of another kind, never a limited edge or a host wait. `then`
  must name the step whose edge it is (`wait_host_target_invalid`), and a host wait
  without `limit` or `else` is `wait_limit_required`. It carries no `onHandBack` and no
  `rule`; its rule is `host.healthy` on source `host`. Each entry is counted in the run
  record's `edges` when the run starts waiting. `useful workflow run resume` resolves it
  once every root `requires.tools` name resolves and the root's `requires.check`, run in
  the execution root with a root step's environment and standard input closed, exits 0
  within 60 seconds; otherwise the wait holds. A resolved host wait continues at `then`
  with reason `host`.
- An `external` wait carries `rule: {source, event, where}` and no other wait may
  (`wait_rule_required`, `wait_rule_unsupported`). `source` names a provider other than
  `um`, `event` one event name or a list, and `where` equalities joined by ` and ` over
  `event.<path>`, quoted literals, `true`, `false`, `inputs.<name>` (a `text` input) and
  `outputs.<step>.<output>` (a `text` export of an earlier step), for example
  `event.pullRequest == outputs.design.pullRequest`. Anything else in the rule is
  `wait_rule_invalid`; an operand naming another value is `wait_rule_reference_invalid`.
  For `cloud` / `run.ended`, `where` must equate `event.runId` with a quoted literal,
  a text input or a text output (`wait_rule_invalid` otherwise). Only a matching run-ended
  event delivered to the waiting run resolves it.

`forEach` runs the child once per element of a `json` list, in order. It is a reference
or `{items: <reference>, empty: <outcome>}`, `empty` the outcome for an empty list:

```yaml
  build:
    kind: workflow
    workflow: build.yaml
    forEach: outputs.design.parts
    inputs:
      part: { ref: item.name }
    on: { built: exit.landed, failed: exit.failed }
```

It names a `json` root input or a `json` export of an earlier step; anything else is
`for_each_reference_invalid`, and an `empty` the child lacks `for_each_empty_undeclared`,
both at location `step_for_each`.

A workflow with a `workflow` step is edge-scheduled. Every ordinary step in it must be a
`workflow` step (`edge_scheduling_kind`), the first step in document order is the entry,
and every other step must be the target of some edge (`step_unreachable`); both failures
are at location `step`. References supply values but add no dependency. `outcomes` may be
declared alone, because the `exit` edge a run reaches chooses the outcome; an `outcome`
block is `invalid_outcome_declaration`. Finalizers work as in any workflow. A
`workflowPath` run refuses `workflow` steps.

A child with `workflow` steps is a nested workflow. Its children cannot declare
`workflow` steps. A deeper child or cycle is `child_workflow_nested` at the outer
file's step. Nested workflows support `answer`, `repair` and `host` waits. For
`answer` and `repair`, the same nested run continues at `then`, which must name the
waiting step or another step in that nested workflow. A `host` wait continues at
the waiting step. `forEach`, other wait kinds and exits as `then` are
`nested_workflow_unsupported` at the parent's step. The remedy names the nested step.
Stages run inside the parent's step. The root run holds the nested workflow's waits
and controls.

## Complete example

This definition demonstrates direct command vectors, an inferred file-data edge, an
export, and an all-outcome finalizer. Command programs and runtime output files are
checked only when a separately authorized run uses them.

<!-- workflow-reference-fixture:installed-workflow:begin -->
```yaml
# yaml-language-server: $schema=https://docs.usefulmachinery.com/schemas/workflow-v1.schema.json
schemaVersion: 1
description: Build and summarize a report, then always clean up.

steps:
  build:
    kind: cmd
    command:
      argv: ["./scripts/build.sh"]
    outputs:
      report:
        kind: file
        from: path
        path: artifacts/report.json
        mediaType: application/json

  summarize:
    kind: cmd
    inputs:
      report:
        ref: outputs.build.report
    command:
      argv: ["./scripts/summarize.sh"]
    outputs:
      summary:
        kind: text
        from: path
        path: artifacts/summary.txt

finalizers:
  cleanup:
    kind: cmd
    when: [succeeded, failed, cancelled]
    inputs:
      context:
        ref: finalization.context
    command:
      argv: ["./scripts/cleanup.sh"]

exports:
  summary:
    ref: outputs.summarize.summary
```
<!-- workflow-reference-fixture:installed-workflow:end -->

The `build -> summarize` edge is inferred from the output reference. Adding
`dependsOn: [build]` to `summarize` would be valid but redundant: the data edge
already requires `build` to succeed. `cleanup` is required by default and is considered
after every ordinary outcome.

## Safety boundaries

- Begin with read-only inspection. Do not activate an untrusted repository environment
  merely to inspect it.
- Preserve existing, partial, and unrelated files. Show collisions and obtain approval
  before replacing content.
- Authoring files, validating a definition, running a workflow, executing repository
  checks, installing tools, using the network, and mutating source control are separate
  authority boundaries.
- Never inspect or reproduce provider credentials. A valid definition proves neither
  credential readiness nor harness/model availability.
- Pass commands and paths through an argument-vector process interface. Never
  interpolate repository text or paths into shell source.
- Inputs and profiles are data, not permission to access files, processes, networks,
  tools, secrets, credentials, or repositories.

Workflow V1 has no workflow-declared retry, timeout, loop, matrix, fan-out, or
concurrency field. A workflow file has no field for an environment variable value or a
secret value.

## Schema retrieval and authoritative validation

Print the installed raw structural contract, unchanged and without network access:

```sh
useful workflow schema
```

The schema checks document structure only. Validate a complete materialized source
bundle with the installed CLI:

```sh
useful workflow validate \
  --source-root <ROOT> \
  <WORKFLOW_FILE> \
  --json
```

`workflow validate --json` is authoritative for graph, type, reference, path, policy,
and static-source validation. It returns one structured result. Accept the definition
only when the process succeeds and the closed `outcome` is `valid`. Validation does not
execute commands or agents, inspect credentials, check model access, or contact
Useful Machinery.

For the complete online contract, use the public
[authoring guide](https://docs.usefulmachinery.com/agent/workflow-authoring.md),
[language reference](https://docs.usefulmachinery.com/reference/workflow-v1.md), and
[raw schema](https://docs.usefulmachinery.com/schemas/workflow-v1.schema.json).
