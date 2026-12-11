//! Nested workflow runs: a root `workflow` step whose child declares `workflow` steps of its
//! own runs that child's stages and loops its edges inside the step.

use crate::CandidateCommand;

use std::fs;
use std::path::{Path, PathBuf};

use super::workflow_continue::{
    attempt_count, chained, completed, host_waiting_run, ordinals_of, read_json,
};
use super::workflow_definition::Home;
use super::workflow_run::{
    ACTOR_VARIABLES, INHERITED_SOURCE_COMMIT, TreeBundle, assert_run_view_accepts,
    command_with_inherited_actor, given_actor, given_source_revision, isolated_command,
    member_actor_options, progress_records, result_step, run_record, source_revision_options,
};
use super::workflow_run_control::{
    attempt_result, control_command, failed_stage_line, plain_status, step_states, summary_row,
    summary_wait_line,
};
use super::workflow_status::signed_out;

/// The root of the nested tree: `outer` fans out over the `parts` input into the nested
/// workflow `part.yaml`, and `finish` follows it. The root admits both test variables.
pub(super) const NESTED_TREE_ROOT: &str = "schemaVersion: 1
programs: [bin]
environmentPassthrough: [NESTED_VISIBLE, NESTED_HIDDEN]
inputs:
  parts:
    kind: json
outcomes: [landed, failed]
steps:
  outer:
    kind: workflow
    workflow: part.yaml
    forEach: inputs.parts
    inputs:
      part:
        ref: item.name
    on:
      checked: finish
      failed: exit.failed
  finish:
    kind: workflow
    workflow: finish.yaml
    on:
      finished: exit.landed
      failed: exit.failed
";

/// The nested workflow: `work`, then `check`, whose first outcome hands back to `work` under
/// a limit of one and whose second exits. It lists only `NESTED_VISIBLE`.
pub(super) const NESTED_TREE_PART: &str = "schemaVersion: 1
environmentPassthrough: [NESTED_VISIBLE]
inputs:
  part:
    kind: text
outcomes: [checked, failed]
steps:
  work:
    kind: workflow
    workflow: work.yaml
    inputs:
      part:
        ref: inputs.part
    on:
      worked: check
      failed: exit.failed
  check:
    kind: workflow
    workflow: check.yaml
    inputs:
      part:
        ref: inputs.part
    on:
      again:
        then: work
        limit: 1
        else: exit.checked
      done: exit.checked
      failed: exit.failed
";

/// A stage that runs `stage NAME` for its `part` and routes on the verdict it writes. Every
/// stage lists both test variables, so the nested workflow's list alone narrows them.
fn nested_tree_stage(name: &str, outcomes: &str, part: bool) -> String {
    let (inputs, step_inputs) = if part {
        (
            "inputs:\n  part:\n    kind: text\n",
            "    inputs:\n      part:\n        ref: inputs.part\n",
        )
    } else {
        ("", "")
    };
    format!(
        "schemaVersion: 1
environmentPassthrough: [NESTED_VISIBLE, NESTED_HIDDEN]
{inputs}outcomes: [{outcomes}]
outcome:
  from: outputs.decide.verdict
  onFailure: failed
steps:
  decide:
    kind: cmd
{step_inputs}    command:
      argv: [stage, {name}]
    outputs:
      verdict:
        kind: text
        from: path
        path: verdict-{name}.txt
"
    )
}

/// `stage NAME` appends `NAME PART` to the execution root's `stages.log`, the values of
/// both test variables it sees to `seen-NAME-PART` and the four source variables, one per
/// line, to `source-NAME-PART`; `check` decides `again` the first time it runs for a part and
/// `done` after that.
const NESTED_TREE_PROGRAM: &str = "#!/bin/sh
set -eu
fixture=.
stage=$1
part=-
if [ -f \"${USEFUL_STEP_INPUTS:-}/values/part\" ]; then
  part=$(cat \"$USEFUL_STEP_INPUTS/values/part\")
fi
printf '%s %s\\n' \"$stage\" \"$part\" >> \"$fixture/stages.log\"
printf 'visible=%s hidden=%s\\n' \"${NESTED_VISIBLE-unset}\" \"${NESTED_HIDDEN-unset}\" >> \"$fixture/seen-$stage-$part\"
printf '%s\\n' \"${USEFUL_SOURCE_COMMIT_OID-unset}\" \"${USEFUL_SOURCE_BRANCH-unset}\" \"${USEFUL_WORKFLOW_SOURCE_BRANCH-unset}\" \"${USEFUL_WORKFLOW_SOURCE_COMMIT_OID-unset}\" >> \"$fixture/source-$stage-$part\"
case $stage in
  work) printf worked ;;
  check) if [ -e \"checked-$part\" ]; then printf done; else : > \"checked-$part\"; printf again; fi ;;
  finish) printf finished ;;
esac > \"verdict-$stage.txt\"
";

/// The nested tree: the root, `part.yaml` and the stages `work`, `check` and `finish`.
pub(super) fn nested_tree() -> TreeBundle {
    let bundle = TreeBundle::new(NESTED_TREE_ROOT);
    bundle.write_source("part.yaml", NESTED_TREE_PART);
    bundle.write_source(
        "work.yaml",
        &nested_tree_stage("work", "worked, failed", true),
    );
    bundle.write_source(
        "check.yaml",
        &nested_tree_stage("check", "again, done, failed", true),
    );
    bundle.write_source(
        "finish.yaml",
        &nested_tree_stage("finish", "finished, failed", false),
    );
    bundle.write_program(
        "bin/stage",
        &format!("{NESTED_TREE_PROGRAM}printf '%s\\n' {ACTOR_VARIABLES} >> \"$fixture/actor-$stage-$part\"\n"),
    );
    bundle
}

/// `useful workflow run create` of the nested tree over parts `a` and `b`, with both test
/// variables set in the launching environment.
pub(super) fn create_nested(bundle: &TreeBundle, name: &str) -> std::process::Output {
    nested_command(bundle, name).candidate_output().unwrap()
}

/// The command `create_nested` runs, to spawn.
pub(super) fn nested_command(bundle: &TreeBundle, name: &str) -> std::process::Command {
    let mut command = isolated_command(&nested_args(bundle, name, &[]));
    command
        .env("NESTED_VISIBLE", "shown")
        .env("NESTED_HIDDEN", "secret");
    command
}

/// The arguments of `useful workflow run create` of the nested tree over parts `a` and `b` into
/// the run directory `name`, with `extra` before the last.
fn nested_args(bundle: &TreeBundle, name: &str, extra: &[&str]) -> Vec<String> {
    let mut args = bundle.args(&bundle.result(name));
    let parts = r#"[{"name":"a"},{"name":"b"}]"#;
    args.splice(
        args.len() - 1..args.len() - 1,
        ["--input-json", "parts", parts]
            .iter()
            .chain(extra)
            .map(|arg| (*arg).to_owned()),
    );
    args
}

/// The nested run of `outer`'s element `item` under the root run `run`.
pub(super) fn nested_run(run: &Path, item: u64) -> std::path::PathBuf {
    run.join(format!("children/outer/{item:06}/000001"))
}

// Each element's nested run runs its stages under its own directory, loops its limited edge in new
// attempts of the same run with its own count, and exits with the outcome the root routes on; the
// nested workflow's environment list narrows its stages'.
#[test]
fn a_nested_workflow_runs_its_stages_and_loops_its_edges_inside_the_parents_step() {
    let bundle = nested_tree();
    let output = create_nested(&bundle, "nested");
    let terminal = completed(&output);
    assert_eq!(terminal["outcome"], "succeeded", "{terminal}");
    let run = fs::canonicalize(bundle.result("nested")).unwrap();
    let root = run_record(&run);
    assert_eq!(root["state"], "exited", "{root}");
    assert_eq!(root["outcome"], "landed", "{root}");
    assert_eq!(root["edges"], serde_json::json!({}), "{root}");
    assert_eq!(attempt_count(&run), 1);
    assert_eq!(
        ordinals_of(&run.join("children/outer")),
        ["000001", "000002"]
    );

    for (item, part) in [(1, "a"), (2, "b")] {
        let nested = nested_run(&run, item);
        assert_eq!(ordinals_of(nested.parent().unwrap()), ["000001"]);
        let record = run_record(&nested);
        assert_eq!(record["state"], "exited", "{record}");
        assert_eq!(record["outcome"], "checked", "{record}");
        assert_eq!(
            record["parent"],
            serde_json::json!({"run": root["id"], "step": "outer", "item": item})
        );
        assert_eq!(
            record["edges"],
            serde_json::json!({"check.again": 1}),
            "{record}"
        );
        assert_eq!(record["attempts"], 2, "{record}");
        assert_eq!(attempt_count(&nested), 2);
        for stage in ["work", "check"] {
            let stages = nested.join("children").join(stage);
            assert_eq!(ordinals_of(&stages), ["000001", "000002"], "{part} {stage}");
            for ordinal in ["000001", "000002"] {
                let stage_record = read_json(&stages.join(ordinal).join("run.json"));
                assert_eq!(stage_record["parent"]["run"], record["id"]);
                assert_eq!(stage_record["parent"]["step"], stage);
                assert_eq!(stage_record["state"], "exited");
            }
            assert_eq!(
                fs::read_to_string(bundle.execution_root().join(format!("seen-{stage}-{part}")))
                    .unwrap(),
                "visible=shown hidden=unset\n".repeat(2),
                "{part} {stage}"
            );
        }
        assert!(!run.join("children/work").exists());
    }
    assert_eq!(
        fs::read_to_string(bundle.execution_root().join("stages.log")).unwrap(),
        "work a\ncheck a\nwork a\ncheck a\nwork b\ncheck b\nwork b\ncheck b\nfinish -\n"
    );
}

#[test]
fn a_skipped_child_export_is_unavailable_in_the_parent() {
    let bundle = TreeBundle::new(
        "schemaVersion: 1
outcomes: [landed, failed]
steps:
  design:
    kind: workflow
    workflow: design.yaml
    on:
      planned: exit.landed
      failed: exit.failed
exports:
  pr: {ref: outputs.design.pr}
",
    );
    bundle.write_source(
        "design.yaml",
        r#"schemaVersion: 1
inputs:
  go: {kind: text, default: "no"}
outcomes: [planned, failed]
outcome:
  from: outputs.decide.verdict
  onFailure: failed
steps:
  decide:
    kind: cmd
    command: {argv: [sh, -c, 'printf planned > verdict.txt']}
    outputs:
      verdict: {kind: text, from: path, path: verdict.txt}
  maybe:
    kind: cmd
    condition: {equals: [{ref: inputs.go}, {value: "yes"}]}
    command: {argv: [sh, -c, 'printf 7 > pr.txt']}
    outputs:
      pr: {kind: text, from: path, path: pr.txt}
exports:
  pr: {ref: outputs.maybe.pr}
"#,
    );
    let destination = bundle.result("parent");
    let output = isolated_command(&bundle.args(&destination))
        .candidate_output()
        .unwrap();
    let terminal = completed(&output);
    assert_eq!(result_step(&terminal, "design")["state"], "succeeded");
    let child = attempt_result(&destination.join("children/design/000001"), 1);
    assert_eq!(
        child["exports"]["pr"],
        serde_json::json!({"state": "unavailable", "reason": "source_skipped"})
    );
    assert_eq!(
        terminal["result"]["exports"]["pr"],
        serde_json::json!({"state": "unavailable", "reason": "source_failed"})
    );
    assert_run_view_accepts(&destination);
}

// Every child run's step, a nested run's stages and the later attempts its edge starts
// included, sees the revision the root was created with, whatever the launching
// environment holds.
#[test]
fn a_child_runs_steps_see_the_source_revision_the_root_was_created_with() {
    let bundle = nested_tree();
    let options = source_revision_options();
    let options = options.iter().map(String::as_str).collect::<Vec<_>>();
    let output = isolated_command(&nested_args(&bundle, "source", &options))
        .env("USEFUL_SOURCE_COMMIT_OID", INHERITED_SOURCE_COMMIT)
        .candidate_output()
        .unwrap();
    let terminal = completed(&output);
    assert_eq!(terminal["outcome"], "succeeded", "{terminal}");
    assert_nested_step_observations(&bundle, "source", &given_source_revision());
}

#[test]
fn a_child_runs_steps_see_the_actor_the_root_was_created_with() {
    let bundle = nested_tree();
    let options = member_actor_options();
    let options = options.iter().map(String::as_str).collect::<Vec<_>>();
    let output = command_with_inherited_actor(&nested_args(&bundle, "actor", &options))
        .candidate_output()
        .unwrap();
    let terminal = completed(&output);
    assert_eq!(terminal["outcome"], "succeeded", "{terminal}");
    assert_nested_step_observations(&bundle, "actor", &given_actor());
}

fn assert_nested_step_observations(bundle: &TreeBundle, prefix: &str, expected: &str) {
    for (stage, part, runs) in [
        ("work", "a", 2),
        ("check", "a", 2),
        ("work", "b", 2),
        ("check", "b", 2),
        ("finish", "-", 1),
    ] {
        assert_eq!(
            fs::read_to_string(
                bundle
                    .execution_root()
                    .join(format!("{prefix}-{stage}-{part}"))
            )
            .unwrap(),
            expected.repeat(runs),
            "{stage} {part}"
        );
    }
}

/// A tree three admissions deep: the root runs `router.yaml`, which runs `stage.yaml`,
/// whose command writes the four test variables it sees to `seen.txt`. The root lists
/// only `ROOT_ONLY` and carries `requires`; neither child lists or declares anything.
fn declaring_tree(requires: &str) -> TreeBundle {
    let bundle = TreeBundle::new(&format!(
        "schemaVersion: 1
environmentPassthrough: [ROOT_ONLY]
{requires}outcomes: [done, failed]
steps:
  route:
    kind: workflow
    workflow: router.yaml
    on:
      routed: exit.done
      failed: exit.failed
"
    ));
    bundle.write_source(
        "router.yaml",
        "schemaVersion: 1
outcomes: [routed, failed]
steps:
  stage:
    kind: workflow
    workflow: stage.yaml
    on:
      staged: exit.routed
      failed: exit.failed
",
    );
    bundle.write_source(
        "stage.yaml",
        "schemaVersion: 1
outcomes: [staged, failed]
outcome:
  from: outputs.observe.verdict
  onFailure: failed
steps:
  observe:
    kind: cmd
    command:
      argv: [sh, -c, 'printf \"%s %s %s %s\" \"${GH_TOKEN-unset}\" \"${GH_TOKEN_FILE-unset}\" \"${GITLAB_TOKEN-unset}\" \"${ROOT_ONLY-unset}\" > seen.txt && printf staged > verdict.txt']
    outputs:
      verdict:
        kind: text
        from: path
        path: verdict.txt
",
    );
    bundle
}

// A stage two child runs below a root that declares `github` sees its names although neither child
// file lists them, and none of the root's own list.
#[test]
fn a_stage_of_a_tree_receives_the_names_of_the_roots_declared_integrations() {
    for (requires, expected) in [
        (
            "requires:\n  integrations:\n    github: {}\n",
            "local-gh-token /local/gh-token unset unset",
        ),
        ("", "unset unset unset unset"),
    ] {
        let bundle = declaring_tree(requires);
        let output = isolated_command(&bundle.args(&bundle.result("declared")))
            .env("GH_TOKEN", "local-gh-token")
            .env("GH_TOKEN_FILE", "/local/gh-token")
            .env("GITLAB_TOKEN", "local-gitlab-token")
            .env("ROOT_ONLY", "root-only")
            .candidate_output()
            .unwrap();
        let terminal = completed(&output);
        assert_eq!(terminal["outcome"], "succeeded", "{terminal}");
        assert_eq!(
            fs::read_to_string(bundle.execution_root().join("seen.txt")).unwrap(),
            expected,
            "{requires:?}"
        );
    }
}

// SC-WFEXEC-8
#[test]
fn a_nested_workflow_delivers_only_its_own_integration_names() {
    let command = |file: &str| {
        format!(
            r#"    command:
      argv: [sh, -c, 'printf "%s %s %s %s %s %s" "${{GH_TOKEN-unset}}" "${{GH_TOKEN_FILE-unset}}" "${{USEFUL_LINEAR_ACCESS_TOKEN-unset}}" "${{USEFUL_LINEAR_ACCESS_TOKEN_FILE-unset}}" "${{GITLAB_TOKEN-unset}}" "${{WORKFLOW_VISIBLE-unset}}" > {file}.txt']
"#
        )
    };
    let bundle = TreeBundle::new(&format!(
        r#"schemaVersion: 1
requires:
  integrations:
    github: {{}}
    linear: {{}}
environmentPassthrough: [WORKFLOW_VISIBLE]
steps:
  wide:
    kind: workflow
    workflow: wide.yaml
    on:
      succeeded: narrow
      failed: exit.failed
  narrow:
    kind: workflow
    workflow: narrow.yaml
    on:
      succeeded: exit.succeeded
      failed: exit.failed
finalizers:
  observe:
    when: [succeeded]
    kind: cmd
{}"#,
        command("root")
    ));
    bundle.write_source(
        "narrow.yaml",
        &format!(
            r#"schemaVersion: 1
requires: {{integrations: {{github: {{}}}}}}
environmentPassthrough: [USEFUL_LINEAR_ACCESS_TOKEN]
steps:
  inner:
    kind: workflow
    workflow: inner.yaml
    on:
      succeeded: exit.succeeded
      failed: exit.failed
finalizers:
  observe:
    when: [succeeded]
    kind: cmd
{}"#,
            command("narrow")
        ),
    );
    for file in ["wide", "inner"] {
        bundle.write_source(
            &format!("{file}.yaml"),
            &format!(
                "schemaVersion: 1\nsteps:\n  observe:\n    kind: cmd\n{}",
                command(file)
            ),
        );
    }

    let output = isolated_command(&bundle.args(&bundle.result("integration-environment")))
        .env("GH_TOKEN", "local-gh-token")
        .env("GH_TOKEN_FILE", "/local/gh-token")
        .env("USEFUL_LINEAR_ACCESS_TOKEN", "local-linear-token")
        .env("USEFUL_LINEAR_ACCESS_TOKEN_FILE", "/local/linear-token")
        .env("GITLAB_TOKEN", "local-gitlab-token")
        .env("WORKFLOW_VISIBLE", "visible")
        .output()
        .unwrap();
    let terminal = completed(&output);
    assert_eq!(terminal["outcome"], "succeeded", "{terminal}");

    for (file, expected) in [
        (
            "root",
            "local-gh-token /local/gh-token local-linear-token /local/linear-token unset visible",
        ),
        (
            "wide",
            "local-gh-token /local/gh-token local-linear-token /local/linear-token unset unset",
        ),
        (
            "narrow",
            "local-gh-token /local/gh-token unset unset unset unset",
        ),
        (
            "inner",
            "local-gh-token /local/gh-token unset unset unset unset",
        ),
    ] {
        assert_eq!(
            fs::read_to_string(bundle.execution_root().join(format!("{file}.txt"))).unwrap(),
            expected,
            "{file}.yaml"
        );
    }
}

// SC-SECRET-1
#[test]
fn a_stage_that_narrows_its_secrets_reads_only_the_keys_it_keeps() {
    let command = |file: &str| {
        format!(
            r#"    command:
      argv: [sh, -c, 'printf "%s %s %s" "${{DEPLOY_KEY-unset}}" "${{DEPLOY_KEY_FILE-unset}}" "${{NOTIFY_TOKEN-unset}}" > {file}.txt']
"#
        )
    };
    let bundle = TreeBundle::new(&format!(
        r#"schemaVersion: 1
environmentPassthrough: [DEPLOY_KEY]
requires:
  secrets: {{DEPLOY_KEY: {{}}, NOTIFY_TOKEN: {{}}}}
steps:
  stage:
    kind: workflow
    workflow: stage.yaml
    on:
      succeeded: exit.succeeded
      failed: exit.failed
finalizers:
  observe:
    when: [succeeded]
    kind: cmd
{}"#,
        command("root")
    ));
    bundle.write_source(
        "stage.yaml",
        &format!(
            r#"schemaVersion: 1
environmentPassthrough: [DEPLOY_KEY]
requires: {{secrets: {{NOTIFY_TOKEN: {{}}}}}}
steps:
  observe:
    kind: cmd
{}"#,
            command("stage")
        ),
    );

    let output = isolated_command(&bundle.args(&bundle.result("secret-environment")))
        .env("DEPLOY_KEY", "local-deploy-key")
        .env("DEPLOY_KEY_FILE", "/local/deploy-key")
        .env("NOTIFY_TOKEN", "local-notify-token")
        .output()
        .unwrap();
    let terminal = completed(&output);
    assert_eq!(terminal["outcome"], "succeeded", "{terminal}");

    for (file, expected) in [
        (
            "root",
            "local-deploy-key /local/deploy-key local-notify-token",
        ),
        ("stage", "unset unset local-notify-token"),
    ] {
        assert_eq!(
            fs::read_to_string(bundle.execution_root().join(format!("{file}.txt"))).unwrap(),
            expected,
            "{file}.yaml"
        );
    }
}

/// The nested workflow of the asking tree: `ask` waits for answers when it is blocked, and
/// `work` after it waits for a repair when it fails; each wait continues at its own step.
pub(super) const ASKING_TREE_PART: &str = "schemaVersion: 1
environmentPassthrough: [NESTED_VISIBLE]
inputs:
  part:
    kind: text
outcomes: [checked, failed]
steps:
  ask:
    kind: workflow
    workflow: ask.yaml
    inputs:
      part:
        ref: inputs.part
      answers:
        ref: controls.answers
    on:
      asked: work
      blocked:
        wait: answer
        then: ask
      failed: exit.failed
  work:
    kind: workflow
    workflow: work.yaml
    inputs:
      part:
        ref: inputs.part
    on:
      worked: exit.checked
      failed:
        wait: repair
        then: work
";

/// A stage that runs `nested-step NAME VERDICT` for its `part`. `ask` and `prepareChange`
/// take answers and export questions and a summary. `applyDecision` takes answers and the
/// draft. `work` runs `prep` before `decide`.
fn asking_tree_stage(
    name: &str,
    outcomes: &str,
    verdict: &str,
    separate_workspace: bool,
) -> String {
    let answers = "  answers:\n    kind: json\n    optional: true\n";
    let mapped_answers = "      answers:\n        ref: inputs.answers\n";
    let (inputs, mapped, prep, exported) = match name {
        "ask" | "prepareChange" => (
            answers.to_owned(),
            mapped_answers.to_owned(),
            "",
            "      questions:\n        kind: text\n        from: path\n        path: questions.txt\n      summary:\n        kind: text\n        from: path\n        path: summary.txt\nexports:\n  questions:\n    ref: outputs.decide.questions\n  summary:\n    ref: outputs.decide.summary\n",
        ),
        "applyDecision" => (
            format!("{answers}  draft:\n    kind: text\n"),
            format!("{mapped_answers}      draft:\n        ref: inputs.draft\n"),
            "",
            "",
        ),
        "work" => (
            String::new(),
            String::new(),
            "  prep:\n    kind: cmd\n    inputs:\n      part:\n        ref: inputs.part\n    command:\n      argv: [nested-prep]\n  decide:\n    dependsOn: [prep]\n",
            "",
        ),
        _ => (String::new(), String::new(), "", ""),
    };
    let decide = if prep.is_empty() { "  decide:\n" } else { "" };
    let workspace = if separate_workspace {
        "    workspace: new\n"
    } else {
        ""
    };
    format!(
        "schemaVersion: 1
inputs:
  part:
    kind: text
{inputs}outcomes: [{outcomes}]
outcome:
  from: outputs.decide.verdict
  onFailure: failed
steps:
{prep}{decide}    kind: cmd
{workspace}    inputs:
      part:
        ref: inputs.part
{mapped}    command:
      argv: [nested-step, {name}, {verdict}]
    outputs:
      verdict:
        kind: text
        from: path
        path: verdict-{name}.txt
{exported}"
    )
}

/// `nested-step NAME VERDICT` appends `NAME PART` to the execution root's `stages.log` and
/// records its answers and draft, when present, as `answers-NAME-PART` and `draft-NAME-PART`.
/// While the execution root holds `hold-NAME-PART` it writes `held-NAME-PART` and sleeps until
/// `release-NAME-PART` appears; it fails while `fail-NAME-PART` exists, and otherwise reports
/// the verdict `verdict-NAME-PART` holds, else `VERDICT`, with a question and a summary about
/// the part. The question comes from `question-NAME-PART` when that file exists.
const ASKING_TREE_PROGRAM: &str = "#!/bin/sh
set -eu
fixture=.
stage=$1
part=-
if [ -f \"${USEFUL_STEP_INPUTS:-}/values/part\" ]; then
  part=$(cat \"$USEFUL_STEP_INPUTS/values/part\")
fi
printf '%s %s\\n' \"$stage\" \"$part\" >> \"$fixture/stages.log\"
if [ -f \"${USEFUL_STEP_INPUTS:-}/values/answers\" ]; then
  answers=$(cat \"$USEFUL_STEP_INPUTS/values/answers\")
  if [ \"$answers\" != null ]; then
    printf '%s' \"$answers\" > \"$fixture/answers-$stage-$part\"
  fi
fi
if [ -f \"${USEFUL_STEP_INPUTS:-}/values/draft\" ]; then
  cat \"$USEFUL_STEP_INPUTS/values/draft\" > \"$fixture/draft-$stage-$part\"
fi
if [ -e \"$fixture/hold-$stage-$part\" ]; then
  : > \"$fixture/held-$stage-$part\"
  while [ ! -e \"$fixture/release-$stage-$part\" ]; do sleep 0.1; done
fi
if [ -e \"$fixture/fail-$stage-$part\" ]; then
  exit 1
fi
if [ -e \"$fixture/verdict-$stage-$part\" ]; then
  cat \"$fixture/verdict-$stage-$part\" > \"verdict-$stage.txt\"
else
  printf '%s' \"$2\" > \"verdict-$stage.txt\"
fi
if [ -e \"$fixture/question-$stage-$part\" ]; then
  cat \"$fixture/question-$stage-$part\" > questions.txt
else
  printf '1. which way for %s?' \"$part\" > questions.txt
fi
printf '%s needs a decision' \"$part\" > summary.txt
";

/// `nested-prep` appends `prep PART` to the execution root's `preps.log`.
const ASKING_TREE_PREP: &str = "#!/bin/sh
set -eu
fixture=.
printf 'prep %s\\n' \"$(cat \"$USEFUL_STEP_INPUTS/values/part\")\" >> \"$fixture/preps.log\"
";

/// The nested tree whose nested workflow is `ASKING_TREE_PART`: `outer` fans out over parts
/// `a` and `b` into `ask` and then `work`, and `finish` follows.
pub(super) fn asking_tree() -> TreeBundle {
    asking_tree_with_workspaces(false)
}

fn asking_tree_with_workspaces(separate: bool) -> TreeBundle {
    let bundle = nested_tree();
    bundle.write_source("part.yaml", ASKING_TREE_PART);
    bundle.write_source(
        "ask.yaml",
        &asking_tree_stage("ask", "asked, blocked, failed", "asked", separate),
    );
    bundle.write_source(
        "work.yaml",
        &asking_tree_stage("work", "worked, failed", "worked", separate),
    );
    if separate {
        install_external_nested_controls(&bundle);
        bundle.write_fixture_program(
            "bin/nested-prep",
            &ASKING_TREE_PREP.replace("fixture=.", "fixture=FIXTURE_DIR"),
        );
    } else {
        bundle.write_program("bin/nested-step", ASKING_TREE_PROGRAM);
        bundle.write_program("bin/nested-prep", ASKING_TREE_PREP);
    }
    bundle
}

const DECISION_TREE_PART: &str = "schemaVersion: 1
inputs:
  part:
    kind: text
outcomes: [checked, failed]
steps:
  prepareChange:
    kind: workflow
    workflow: prepare.yaml
    inputs:
      part:
        ref: inputs.part
      answers:
        ref: controls.answers
    on:
      prepared: applyDecision
      blocked:
        wait: answer
        then: applyDecision
      failed: exit.failed
  applyDecision:
    kind: workflow
    workflow: decision.yaml
    inputs:
      part:
        ref: inputs.part
      answers:
        ref: controls.answers
      draft:
        ref: outputs.prepareChange.summary
    on:
      applied: exit.checked
      failed:
        wait: repair
        then: prepareChange
";

fn decision_tree() -> TreeBundle {
    decision_tree_with_workspaces(false)
}

fn decision_tree_with_workspaces(separate: bool) -> TreeBundle {
    let bundle = nested_tree();
    bundle.write_source("part.yaml", DECISION_TREE_PART);
    bundle.write_source(
        "prepare.yaml",
        &asking_tree_stage(
            "prepareChange",
            "prepared, blocked, failed",
            "prepared",
            separate,
        ),
    );
    bundle.write_source(
        "decision.yaml",
        &asking_tree_stage("applyDecision", "applied, failed", "applied", separate),
    );
    if separate {
        install_external_nested_controls(&bundle);
    } else {
        bundle.write_program("bin/nested-step", ASKING_TREE_PROGRAM);
    }
    bundle
}

/// The rule an `answer` wait derives.
fn answer_rule() -> serde_json::Value {
    serde_json::json!({
        "source": "um",
        "event": ["control.answer"],
        "where": "event.run == run.id and event.wait == wait.id and event.payload.complete == true",
    })
}

/// The root's published wait record, checked against the schema and its latest attempt's
/// copy, and the nested run's own record, which shares its kind and `since`.
fn carried_waits(run: &Path, item: u64) -> (serde_json::Value, serde_json::Value) {
    let wait = read_json(&run.join("wait.json"));
    assert!(
        super::workflow_definition::schema("workflow-run-wait-v1.schema.json").is_valid(&wait),
        "{wait}"
    );
    let latest = attempt_count(run);
    assert_eq!(
        wait,
        read_json(&run.join(format!("attempts/{latest:06}/wait.json")))
    );
    let nested = read_json(&nested_run(run, item).join("wait.json"));
    assert_eq!(nested["kind"], wait["kind"], "{nested}");
    assert_eq!(nested["since"], wait["since"], "{nested}");
    (wait, nested)
}

// A nested run's `answer` wait is entered in its own directory and carried by the root, whose
// record waits at the full path with the nested wait's kind, since and payload, `then` its own step
// and the rule the kind derives for it; the root's step ends `not_reached` and takes no edge.
#[test]
fn a_nested_runs_wait_is_carried_by_the_root_at_its_full_path() {
    let bundle = asking_tree();
    let execution = bundle.execution_root();
    fs::write(execution.join("verdict-ask-b"), "blocked").unwrap();
    let output = create_nested(&bundle, "asking");
    let terminal = completed(&output);
    assert_eq!(terminal["outcome"], "waiting", "{terminal}");
    let run = fs::canonicalize(bundle.result("asking")).unwrap();

    let path = serde_json::json!(["outer", {"item": 2}, "ask"]);
    let record = run_record(&run);
    assert_eq!(record["state"], "waiting", "{record}");
    assert_eq!(record["outcome"], serde_json::Value::Null, "{record}");
    assert_eq!(record["position"], path, "{record}");
    assert_eq!(record["edges"], serde_json::json!({}), "{record}");

    let (wait, nested) = carried_waits(&run, 2);
    assert_eq!(terminal["wait"], wait, "{terminal}");
    assert_eq!(wait["kind"], "answer", "{wait}");
    assert_eq!(wait["step"], path, "{wait}");
    assert_eq!(wait["then"], "outer", "{wait}");
    assert_eq!(wait["rule"], answer_rule(), "{wait}");
    assert_eq!(
        wait["payload"]["questions"], "1. which way for b?",
        "{wait}"
    );
    assert_eq!(wait["payload"]["summary"], "b needs a decision", "{wait}");
    assert_eq!(
        wait["payload"]["child"], "children/outer/000002/000001/children/ask/000001",
        "{wait}"
    );
    assert!(
        run.join(wait["payload"]["child"].as_str().unwrap())
            .is_dir()
    );

    let nested_record = run_record(&nested_run(&run, 2));
    assert_eq!(nested_record["state"], "waiting", "{nested_record}");
    assert_eq!(nested_record["position"], serde_json::json!(["ask"]));
    assert_eq!(nested["step"], serde_json::json!(["ask"]), "{nested}");
    assert_eq!(nested["then"], "ask", "{nested}");
    assert_eq!(
        nested["payload"]["child"], "children/ask/000001",
        "{nested}"
    );
    assert_eq!(nested["payload"]["questions"], wait["payload"]["questions"]);
    assert_eq!(run_record(&nested_run(&run, 1))["state"], "exited");

    let outer = super::workflow_run::result_step(&terminal, "outer");
    assert_eq!(outer["state"], "not_run", "{terminal}");
    assert_eq!(outer["detail"]["code"], "not_reached", "{terminal}");
    let finish = super::workflow_run::result_step(&terminal, "finish");
    assert_eq!(finish["state"], "not_run", "{terminal}");
    assert_eq!(
        fs::read_to_string(execution.join("stages.log")).unwrap(),
        "ask a\nwork a\nask b\n"
    );

    let status = super::workflow_continue::status_document(&run);
    assert_eq!(status["wait"], wait, "{status}");
    assert_eq!(status["record"]["state"], "waiting", "{status}");
}

/// A root whose plain `outer` step runs `NESTED_HOST_PART`; it declares neither tools nor a
/// check, so its host is healthy at once.
const NESTED_HOST_ROOT: &str = "schemaVersion: 1
programs: [bin]
outcomes: [landed, failed]
steps:
  outer:
    kind: workflow
    workflow: part.yaml
    on:
      landed: exit.landed
      failed: exit.failed
";

/// A nested workflow whose `build` stage (`HOST_FAILING_STAGE`) routes `host_failed` to a host
/// wait under a limit of two, then to a `repair` wait.
const NESTED_HOST_PART: &str = "schemaVersion: 1
outcomes: [landed, failed]
steps:
  build:
    kind: workflow
    workflow: stage.yaml
    on:
      planned: exit.landed
      failed: exit.failed
      host_failed:
        wait: host
        then: build
        limit: 2
        else:
          wait: repair
          then: build
";

/// The nested host tree under `root`: `NESTED_HOST_PART` and its failing stage, which exits
/// with the code in the execution root's `exit-code`, here 71, the host's.
fn nested_host_tree(root: &str) -> TreeBundle {
    let bundle = TreeBundle::new(root);
    bundle.write_source("part.yaml", NESTED_HOST_PART);
    bundle.write_source("stage.yaml", super::workflow_continue::HOST_FAILING_STAGE);
    bundle.write_program("bin/decide", super::workflow_continue::HOST_FAILING_PROGRAM);
    fs::write(bundle.execution_root().join("exit-code"), "71").unwrap();
    bundle
}

// A nested stage that fails on its host enters the nested run's host wait, counted in the
// nested run's own record, and the root carries it at its full path with the kind and the
// rule a host wait derives.
#[test]
fn a_nested_runs_host_wait_is_counted_by_the_nested_run_and_carried_by_the_root() {
    let bundle = nested_host_tree(NESTED_HOST_ROOT);
    let run = host_waiting_run(&bundle, "host-nested");

    let wait = read_json(&run.join("wait.json"));
    assert!(
        super::workflow_definition::schema("workflow-run-wait-v1.schema.json").is_valid(&wait),
        "{wait}"
    );
    assert_eq!(wait["kind"], "host", "{wait}");
    assert_eq!(
        wait["step"],
        serde_json::json!(["outer", "build"]),
        "{wait}"
    );
    assert_eq!(wait["then"], "outer", "{wait}");
    assert_eq!(
        wait["rule"],
        super::workflow_continue::host_rule(),
        "{wait}"
    );

    let nested = run.join("children/outer/000001");
    let nested_record = run_record(&nested);
    assert_eq!(nested_record["state"], "waiting", "{nested_record}");
    assert_eq!(
        nested_record["edges"],
        serde_json::json!({"build.host_failed": 1}),
        "{nested_record}"
    );
    assert_eq!(read_json(&nested.join("wait.json"))["kind"], "host");
    let record = run_record(&run);
    assert_eq!(record["state"], "waiting", "{record}");
    assert_eq!(record["edges"], serde_json::json!({}), "{record}");
}

/// A nested workflow for the asking tree whose `check` hands back to `ask` once under a
/// limit before it exits: `ask` waits for answers when it is blocked.
const LOOPING_ASKING_PART: &str = "schemaVersion: 1
environmentPassthrough: [NESTED_VISIBLE]
inputs:
  part:
    kind: text
outcomes: [checked, failed]
steps:
  ask:
    kind: workflow
    workflow: ask.yaml
    inputs:
      part:
        ref: inputs.part
      answers:
        ref: controls.answers
    on:
      asked: check
      blocked:
        wait: answer
        then: ask
      failed: exit.failed
  check:
    kind: workflow
    workflow: check.yaml
    inputs:
      part:
        ref: inputs.part
    on:
      again:
        then: ask
        limit: 1
        else: exit.checked
      done: exit.checked
      failed: exit.failed
";

/// The `show --json` entries of the stages `(step, ordinal, state, outcome)` of the nested
/// run at `nested`: a stage keeps a plain child's shape.
fn shown_stages(nested: &Path, stages: &[(&str, u64, &str, &str)]) -> serde_json::Value {
    stages
        .iter()
        .map(|(step, ordinal, state, outcome)| {
            let directory = nested.join(format!("children/{step}/{ordinal:06}"));
            serde_json::json!({
                "step": step,
                "item": null,
                "ordinal": ordinal,
                "id": run_record(&directory)["id"],
                "state": state,
                "outcome": outcome,
                "directory": directory.to_str().unwrap(),
                "progress": null,
            })
        })
        .collect()
}

// `show` lists each nested run's `edges` counts and its stages under it, and `show` and `status`
// print the position and the carried wait's step at full depth.
#[test]
fn show_lists_a_nested_runs_stages_and_edges_and_prints_full_paths() {
    let bundle = asking_tree();
    bundle.write_source("part.yaml", LOOPING_ASKING_PART);
    fs::write(bundle.execution_root().join("verdict-ask-b"), "blocked").unwrap();
    assert_eq!(
        completed(&create_nested(&bundle, "shown"))["outcome"],
        "waiting"
    );
    let run = fs::canonicalize(bundle.result("shown")).unwrap();
    assert_eq!(
        fs::read_to_string(bundle.execution_root().join("stages.log")).unwrap(),
        "ask a\ncheck a\nask a\ncheck a\nask b\n"
    );

    let output = super::workflow_run_control::run_control(None, "show", &run, &[]);
    let document = last_document(&output);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let path = serde_json::json!(["outer", {"item": 2}, "ask"]);
    assert_eq!(document["position"], "outer[2].ask", "{document}");
    assert_eq!(document["wait"]["step"], path, "{document}");
    let (first, second) = (nested_run(&run, 1), nested_run(&run, 2));
    assert_eq!(
        document["children"],
        serde_json::json!([
            {
                "step": "outer",
                "item": 1,
                "ordinal": 1,
                "id": run_record(&first)["id"],
                "state": "exited",
                "outcome": "checked",
                "directory": first.to_str().unwrap(),
                "progress": null,
                "edges": {"check.again": 1},
                "children": shown_stages(&first, &[
                    ("ask", 1, "exited", "asked"),
                    ("ask", 2, "exited", "asked"),
                    ("check", 1, "exited", "again"),
                    ("check", 2, "exited", "done"),
                ]),
            },
            {
                "step": "outer",
                "item": 2,
                "ordinal": 1,
                "id": run_record(&second)["id"],
                "state": "waiting",
                "outcome": null,
                "directory": second.to_str().unwrap(),
                "progress": null,
                "edges": {},
                "children": shown_stages(&second, &[("ask", 1, "exited", "blocked")]),
            },
        ]),
        "{document}"
    );

    let plain = super::workflow_run_list::shown_plain(&run);
    assert!(plain.contains("\nposition: outer[2].ask\n"), "{plain}");
    assert!(
        plain.contains("\nwait: answer at step outer[2].ask since "),
        "{plain}"
    );
    let children = plain
        .split("\nchildren:\n")
        .nth(1)
        .and_then(|rest| rest.split("\n\n").next())
        .unwrap();
    let rows = children
        .lines()
        .map(|line| {
            let indent = line.len() - line.trim_start().len();
            let mut fields = line.split_whitespace();
            (indent, fields.next().unwrap(), fields.next().unwrap())
        })
        .collect::<Vec<_>>();
    assert_eq!(
        rows,
        [
            (2, "outer", "1"),
            (4, "edges:", "check.again=1"),
            (6, "ask", "-"),
            (6, "ask", "-"),
            (6, "check", "-"),
            (6, "check", "-"),
            (2, "outer", "2"),
            (4, "edges:", "-"),
            (6, "ask", "-"),
        ],
        "{plain}"
    );

    let status = plain_status(&run);
    assert!(
        status.contains("\nwait: answer at step outer[2].ask since "),
        "{status}"
    );
    // A wait without a failed child names no failed stage.
    assert!(
        !status.lines().any(|line| line.starts_with("failed stage:")),
        "{status}"
    );
}

// `interrupt` while a nested stage runs fails the stage `interrupted`, the nested run enters the
// `repair` wait its failed edge names, and the root carries it with the interruption in its
// payload.
#[test]
fn an_interrupted_nested_stage_leaves_the_root_in_the_carried_repair_wait() {
    let bundle = asking_tree();
    let execution = bundle.execution_root().to_owned();
    fs::write(execution.join("hold-work-a"), "").unwrap();
    let destination = bundle.result("interrupted");
    let mut live = nested_command(&bundle, "interrupted")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    super::poll_until(
        "the nested stage's held step",
        || execution.join("held-work-a").exists() && crate::probe_run_ownership(&destination),
        |held| *held,
    );
    let run = fs::canonicalize(&destination).unwrap();
    assert_eq!(
        run_record(&run)["position"],
        serde_json::json!(["outer", {"item": 1}, "work"])
    );

    let output =
        super::workflow_run_control::run_control(None, "interrupt", &run, &["--reason", "pausing"]);
    let document =
        super::workflow_run_control::recorded_as(&output, "interrupt", "interrupted", &run);
    let status = live.wait().unwrap();
    assert_eq!(status.code(), Some(143), "{status:?}");

    let path = serde_json::json!(["outer", {"item": 1}, "work"]);
    let record = run_record(&run);
    assert_eq!(record["state"], "waiting", "{record}");
    assert_eq!(record["position"], path, "{record}");
    let (wait, nested) = carried_waits(&run, 1);
    assert_eq!(document["wait"], wait, "{document}");
    assert_eq!(wait["kind"], "repair", "{wait}");
    assert_eq!(wait["step"], path, "{wait}");
    assert_eq!(wait["then"], "outer", "{wait}");
    assert_eq!(
        wait["payload"]["interrupted"]["reason"], "termination_request",
        "{wait}"
    );
    assert_eq!(
        wait["payload"]["interrupted"]["control"]["payload"],
        serde_json::json!({"reason": "pausing"}),
        "{wait}"
    );
    assert_eq!(
        wait["payload"]["child"], "children/outer/000001/000001/children/work/000001",
        "{wait}"
    );
    assert_eq!(nested["step"], serde_json::json!(["work"]), "{nested}");
    assert_eq!(nested["payload"], {
        let mut payload = wait["payload"].clone();
        payload["child"] = serde_json::json!("children/work/000001");
        payload
    });
    assert_eq!(run_record(&nested_run(&run, 1))["state"], "waiting");
    assert!(!run.join("children/outer/000002").exists());
}

// A nested stage whose child failed enters the nested run's `repair` wait with the child's
// failure in its payload, and the root carries that payload, so the root's wait names the
// failed stage's failing step.
#[test]
fn a_carried_repair_wait_names_the_nested_stages_failed_child() {
    let bundle = asking_tree();
    fs::write(bundle.execution_root().join("fail-work-a"), "").unwrap();
    let terminal = completed(&create_nested(&bundle, "failed-stage"));
    assert_eq!(terminal["outcome"], "waiting", "{terminal}");
    let run = fs::canonicalize(bundle.result("failed-stage")).unwrap();

    let (wait, nested) = carried_waits(&run, 1);
    assert_eq!(terminal["wait"], wait, "{terminal}");
    assert_eq!(wait["kind"], "repair", "{wait}");
    assert_eq!(
        wait["step"],
        serde_json::json!(["outer", {"item": 1}, "work"]),
        "{wait}"
    );
    let child = read_json(
        &nested_run(&run, 1).join("children/work/000001/attempts/000001/result/result.json"),
    );
    assert_eq!(child["outcome"], "failed", "{child}");
    let record = &wait["payload"]["failedChild"];
    assert_eq!(record["outcome"], "failed", "{wait}");
    assert_eq!(record["primaryIssue"]["node"]["id"], "decide", "{wait}");
    assert_eq!(record["primaryIssue"], child["primaryIssue"], "{wait}");
    assert_eq!(&nested["payload"]["failedChild"], record, "{nested}");
}

// The root's wait line, in the summary and in the plain status, names a nested run's failed
// stage and its failing step from the carried wait's payload; the nested stage has no row and
// no record of its own in the root's stream, and the root's `outer` row is as before.
#[test]
fn a_carried_repair_waits_summary_names_the_nested_failed_stage() {
    let bundle = asking_tree();
    fs::write(bundle.execution_root().join("fail-work-a"), "").unwrap();
    let output = create_nested(&bundle, "failed-stage-summary");
    assert_eq!(completed(&output)["outcome"], "waiting");
    let row = summary_row(&output.stderr, "outer");
    assert_eq!(row.get(2).map(String::as_str), Some("not-run"), "{row:?}");
    let wait = summary_wait_line(&output.stderr);
    assert!(
        wait.iter().any(|word| word == "outer[1].work.decide"),
        "{wait:?}"
    );
    assert!(
        !progress_records(&output.stderr)
            .iter()
            .any(|record| record.scope == "outer[1].work" && record.token == "failed"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let run = fs::canonicalize(bundle.result("failed-stage-summary")).unwrap();
    let line = failed_stage_line(&plain_status(&run));
    assert!(
        line.iter().any(|word| word == "outer[1].work.decide"),
        "{line:?}"
    );
}

/// The last JSON document `output` wrote to stdout.
fn last_document(output: &std::process::Output) -> serde_json::Value {
    serde_json::Deserializer::from_slice(&output.stdout)
        .into_iter::<serde_json::Value>()
        .last()
        .and_then(Result::ok)
        .unwrap_or_else(|| {
            panic!(
                "stdout: {}\nstderr: {}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            )
        })
}

/// The asking tree's run whose element 2 waits for answers at `[outer, {item: 2}, ask]`,
/// with its one question answered.
fn answered_nested_run(bundle: &TreeBundle, name: &str) -> std::path::PathBuf {
    answered_nested_run_at(bundle, bundle.execution_root(), name)
}

fn answered_nested_run_at(bundle: &TreeBundle, fixture: &Path, name: &str) -> PathBuf {
    fs::write(fixture.join("verdict-ask-b"), "blocked").unwrap();
    assert_eq!(
        completed(&create_nested(bundle, name))["outcome"],
        "waiting"
    );
    let run = fs::canonicalize(bundle.result(name)).unwrap();
    let output = super::workflow_run_control::run_control(
        None,
        "answer",
        &run,
        &["--question", "1", "--text", "left", "--record-only"],
    );
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    run
}

// A nested workflow under a root step that fans nothing out waits at `[<step>, <nested>]`,
// its nested run the step's own child, and the answered wait continues that nested run in
// place with the answers.
#[test]
fn a_plain_steps_nested_run_waits_at_its_two_element_path_and_continues_in_place() {
    let bundle = asking_tree();
    bundle.write_source(
        "workflow.yaml",
        &NESTED_TREE_ROOT
            .replacen("  parts:\n    kind: json\n", "  part:\n    kind: text\n", 1)
            .replacen("    forEach: inputs.parts\n", "", 1)
            .replacen("        ref: item.name\n", "        ref: inputs.part\n", 1),
    );
    let execution = bundle.execution_root().to_owned();
    fs::write(execution.join("verdict-ask-b"), "blocked").unwrap();
    let mut args = bundle.args(&bundle.result("plain"));
    args.splice(
        args.len() - 1..args.len() - 1,
        ["--input-text", "part", "b"].map(str::to_owned),
    );
    let terminal = completed(&isolated_command(&args).candidate_output().unwrap());
    assert_eq!(terminal["outcome"], "waiting", "{terminal}");
    let run = fs::canonicalize(bundle.result("plain")).unwrap();
    let nested = run.join("children/outer/000001");

    let path = serde_json::json!(["outer", "ask"]);
    assert_eq!(run_record(&run)["position"], path);
    let wait = read_json(&run.join("wait.json"));
    assert_eq!(wait["kind"], "answer", "{wait}");
    assert_eq!(wait["step"], path, "{wait}");
    assert_eq!(wait["then"], "outer", "{wait}");
    assert_eq!(
        wait["payload"]["child"], "children/outer/000001/children/ask/000001",
        "{wait}"
    );
    assert_eq!(read_json(&nested.join("wait.json"))["since"], wait["since"]);

    fs::remove_file(execution.join("verdict-ask-b")).unwrap();
    let terminal = completed(&super::workflow_run_control::run_control(
        None,
        "answer",
        &run,
        &["--text", "left"],
    ));
    assert_eq!(terminal["outcome"], "succeeded", "{terminal}");
    assert_eq!(run_record(&run)["outcome"], "landed");
    assert_eq!(ordinals_of(&run.join("children/outer")), ["000001"]);
    assert_eq!(attempt_count(&nested), 2);
    assert!(!nested.join("wait.json").exists());
    assert_eq!(
        read_json(&execution.join("answers-ask-b")),
        serde_json::json!({"1": "left"})
    );
    assert_eq!(
        fs::read_to_string(execution.join("stages.log")).unwrap(),
        "ask b\nask b\nwork b\nfinish -\n"
    );
}

fn nested_repair_root() -> TreeBundle {
    TreeBundle::new(
        "schemaVersion: 1
environmentPassthrough: [PHASE, COUNTER]
outcomes: [landed, failed]
steps:
  outer:
    kind: workflow
    workflow: part.yaml
    on: {checked: exit.landed, failed: exit.failed}
",
    )
}

fn nested_repair_tree(workspace: Option<&str>, runner: Option<&str>) -> TreeBundle {
    let bundle = nested_repair_root();
    let runner = runner.map_or_else(String::new, |runner| format!("runner: {runner}, "));
    bundle.write_source(
        "part.yaml",
        &format!(
            "schemaVersion: 1
environmentPassthrough: [PHASE, COUNTER]
outcomes: [checked, failed]
steps:
  prepare:
    kind: workflow
    workflow: prepare.yaml
    on: {{succeeded: work, failed: exit.failed}}
  work:
    kind: workflow
    workflow: work.yaml
    on: {{succeeded: exit.checked, failed: {{wait: repair, {runner}then: work}}}}
"
        ),
    );
    let workspace = workspace.map_or_else(String::new, |workspace| {
        format!("    workspace: {workspace}\n")
    });
    bundle.write_source(
        "prepare.yaml",
        r#"schemaVersion: 1
environmentPassthrough: [PHASE, COUNTER]
steps:
  prepare:
    kind: cmd
    workspace: none
    command: {argv: [sh, -ec, 'echo prepare >> "$COUNTER"']}
"#,
    );
    bundle.write_source(
        "work.yaml",
        &format!(
            r#"schemaVersion: 1
environmentPassthrough: [PHASE, COUNTER]
steps:
  build:
    kind: cmd
{workspace}    command: {{argv: [sh, -ec, 'test "$PHASE" = continuation']}}
"#
        ),
    );
    bundle
}

fn nested_repair_wait(
    bundle: &TreeBundle,
    home: &Home,
    counter: &Path,
    step: &str,
    release: Option<serde_json::Value>,
) -> PathBuf {
    let mut create = isolated_command(&["workflow".into(), "run".into(), "create".into()]);
    create
        .arg("--path")
        .arg(bundle.source_root())
        .arg("--execution-root")
        .arg(bundle.execution_root())
        .arg("--json")
        .env("USEFUL_HOME", home.path())
        .env("PHASE", "initial")
        .env("COUNTER", counter);
    let terminal = completed(&signed_out(create));
    let wait = &terminal["wait"];
    assert_eq!(terminal["outcome"], "waiting", "{terminal}");
    assert_eq!(wait["kind"], "repair", "{wait}");
    assert_eq!(wait["step"], serde_json::json!(["outer", step]), "{wait}");
    assert_eq!(wait.get("release"), release.as_ref());
    let run = PathBuf::from(terminal["runDirectory"].as_str().unwrap());
    assert_eq!(
        read_json(&run.join("wait.json")).get("release"),
        release.as_ref()
    );
    run
}

fn retry_nested_repair(
    home: &Home,
    run: &Path,
    counter: &Path,
    args: &[&str],
) -> std::process::Output {
    let mut retry = control_command(Some(home), "retry", run.file_name().unwrap(), args);
    retry.env("PHASE", "continuation").env("COUNTER", counter);
    signed_out(retry)
}

#[test]
fn a_carried_release_wait_reuses_the_nested_run_in_place_and_on_handover() {
    let bundle = nested_repair_tree(Some("new"), Some("release"));
    let home = Home::new();
    let base = bundle.execution_root().parent().unwrap();
    let new_root = base.join("handover");
    fs::create_dir(&new_root).unwrap();
    let release = serde_json::json!({"resumesFrom": "outer"});

    let counter = base.join("handover-calls");
    let run = nested_repair_wait(&bundle, &home, &counter, "work", Some(release.clone()));
    chained(&retry_nested_repair(
        &home,
        &run,
        &counter,
        &["--execution-root", new_root.to_str().unwrap(), "--handover"],
    ));
    assert_eq!(run_record(&run)["outcome"], "landed");
    assert_eq!(ordinals_of(&run.join("children/outer")), ["000001"]);
    assert_eq!(attempt_count(&run.join("children/outer/000001")), 2);
    assert_eq!(fs::read_to_string(&counter).unwrap(), "prepare\n");

    let counter = base.join("in-place-calls");
    let run = nested_repair_wait(&bundle, &home, &counter, "work", Some(release));
    chained(&retry_nested_repair(&home, &run, &counter, &[]));
    assert_eq!(run_record(&run)["outcome"], "landed");
    assert_eq!(ordinals_of(&run.join("children/outer")), ["000001"]);
    assert_eq!(attempt_count(&run.join("children/outer/000001")), 2);
    assert_eq!(fs::read_to_string(counter).unwrap(), "prepare\n");
}

#[test]
fn retry_rebuilds_the_missing_workspace_of_a_nested_child() {
    let bundle = nested_repair_tree(None, None);
    let root = fs::read_to_string(bundle.source_root().join("workflow.yaml")).unwrap();
    bundle.write_source("workflow.yaml", &format!("programs: [bin]\n{root}"));
    bundle.write_program(
        "bin/restore-own",
        r#"#!/bin/sh
set -eu
printf '%s' "$USEFUL_WORKFLOW_ROOT" > "$COUNTER.rebuild-root"
printf '%s' "$PATH" > "$COUNTER.rebuild-path"
echo rebuild >> "$COUNTER"
printf seeded > base.txt
"#,
    );
    bundle.write_source(
        "work.yaml",
        r#"schemaVersion: 1
environmentPassthrough: [PHASE, COUNTER]
steps:
  seed:
    kind: cmd
    workspace:
      type: new
      rebuild: {argv: [restore-own], environmentPassthrough: [COUNTER]}
    command: {argv: [sh, -ec, 'echo seed >> "$COUNTER"; printf seeded > base.txt']}
  build:
    kind: cmd
    workspace: write
    dependsOn: [seed]
    command:
      argv:
        - sh
        - -ec
        - |
          test "$PHASE" = continuation
          test "$(cat base.txt)" = seeded
          printf '%s' "$USEFUL_WORKFLOW_ROOT" > "$COUNTER.build-root"
          printf '%s' "$PATH" > "$COUNTER.build-path"
"#,
    );
    let home = Home::new();
    let counter = bundle.execution_root().parent().unwrap().join("calls");
    let run = nested_repair_wait(&bundle, &home, &counter, "work", None);
    let work = run.join("children/outer/000001/children/work");
    assert_eq!(ordinals_of(&work), ["000001"]);
    let child = work.join("000001");
    fs::remove_dir_all(child.join("workspaces")).unwrap();

    chained(&retry_nested_repair(&home, &run, &counter, &[]));
    assert_eq!(run_record(&run)["outcome"], "landed");
    assert_eq!(attempt_count(&child), 2);
    assert_eq!(
        attempt_result(&child, 2)["continuation"]["workspaceRebuilds"],
        serde_json::json!([{"step": "seed", "outcome": "rebuilt"}])
    );
    assert_eq!(
        fs::read_to_string(&counter).unwrap(),
        "prepare\nseed\nrebuild\n"
    );
    let tree_copy = fs::canonicalize(child.join("workflow/tree")).unwrap();
    let program_dir = tree_copy.join("bin");
    for phase in ["rebuild", "build"] {
        let root = fs::read_to_string(counter.with_extension(format!("{phase}-root"))).unwrap();
        assert_eq!(fs::canonicalize(root).unwrap(), tree_copy, "{phase} root");

        let path = fs::read_to_string(counter.with_extension(format!("{phase}-path"))).unwrap();
        let entries: Vec<_> = std::env::split_paths(&path).collect();
        let first = entries.first().unwrap();
        assert_eq!(
            fs::canonicalize(first).unwrap(),
            program_dir,
            "{phase} PATH"
        );
        if phase == "build" {
            assert_eq!(entries.iter().filter(|entry| *entry == first).count(), 1);
        }
    }
}

#[test]
fn retry_rebuilds_a_nested_stage_workspace_and_continues_the_failed_child() {
    let bundle = nested_repair_root();
    bundle.write_source(
        "part.yaml",
        r#"schemaVersion: 1
environmentPassthrough: [PHASE, COUNTER]
outcomes: [checked, failed]
steps:
  setup: {kind: workflow, workflow: setup.yaml, on: {succeeded: design, failed: exit.failed}}
  design: {kind: workflow, workflow: design.yaml, on: {succeeded: exit.checked, failed: {wait: repair, then: design}}}
"#,
    );
    bundle.write_source(
        "setup.yaml",
        r#"schemaVersion: 1
environmentPassthrough: [COUNTER]
steps:
  open:
    kind: cmd
    workspace:
      type: new
      rebuild:
        environmentPassthrough: [COUNTER]
        argv: [sh, -ec, 'cp "$COUNTER.brief" brief.txt; cp "$COUNTER.draft" draft.txt; echo rebuild >> "$COUNTER"']
    command: {argv: [sh, -ec, 'printf brief > brief.txt; cp brief.txt "$COUNTER.brief"; echo open >> "$COUNTER"']}
"#,
    );
    bundle.write_source(
        "design.yaml",
        r#"schemaVersion: 1
environmentPassthrough: [PHASE, COUNTER]
steps:
  draft:
    kind: cmd
    command: {argv: [sh, -ec, 'test "$(cat brief.txt)" = brief; printf draft > draft.txt; cp draft.txt "$COUNTER.draft"; echo draft >> "$COUNTER"']}
  test:
    kind: cmd
    dependsOn: [draft]
    command: {argv: [sh, -ec, 'test "$PHASE" = continuation; test "$(cat brief.txt)" = brief; test "$(cat draft.txt)" = draft']}
"#,
    );
    let home = Home::new();
    let counter = bundle.execution_root().parent().unwrap().join("calls");
    let run = nested_repair_wait(&bundle, &home, &counter, "design", None);
    let nested = run.join("children/outer/000001");
    let setup = nested.join("children/setup");
    fs::remove_dir_all(setup.join("000001/workspaces")).unwrap();

    chained(&retry_nested_repair(&home, &run, &counter, &[]));
    assert_eq!(run_record(&run)["outcome"], "landed");
    assert_eq!(
        fs::read_to_string(counter).unwrap(),
        "open\ndraft\nrebuild\n"
    );
    assert_eq!(ordinals_of(&setup), ["000001"]);
    assert_eq!(attempt_count(&setup.join("000001")), 1);
    let design = nested.join("children/design");
    assert_eq!(ordinals_of(&design), ["000001"]);
    let child = design.join("000001");
    assert_eq!(attempt_count(&child), 2);
    assert_eq!(
        step_states(&attempt_result(&child, 2)),
        [
            ("draft".to_owned(), "inherited".to_owned()),
            ("test".to_owned(), "succeeded".to_owned()),
        ]
    );
    let result = attempt_result(&nested, 2);
    let continuation = &result["continuation"];
    assert_eq!(continuation["fromSteps"], serde_json::json!(["design"]));
    assert_eq!(
        continuation["workspaceRebuilds"],
        serde_json::json!([{"stage": "setup", "step": "open", "outcome": "rebuilt"}])
    );
}

#[test]
fn handover_reuses_a_carried_release_wait_that_uses_the_execution_root() {
    let bundle = nested_repair_tree(None, Some("release"));
    let home = Home::new();
    let base = bundle.execution_root().parent().unwrap();
    let counter = base.join("calls");
    let new_root = base.join("handover");
    fs::create_dir(&new_root).unwrap();
    let run = nested_repair_wait(
        &bundle,
        &home,
        &counter,
        "work",
        Some(serde_json::json!({"resumesFrom": "outer"})),
    );
    let output = retry_nested_repair(
        &home,
        &run,
        &counter,
        &["--execution-root", new_root.to_str().unwrap(), "--handover"],
    );
    chained(&output);
    assert_eq!(run_record(&run)["outcome"], "landed");
    assert_eq!(ordinals_of(&run.join("children/outer")), ["000001"]);
    assert_eq!(attempt_count(&run.join("children/outer/000001")), 2);
    assert_eq!(fs::read_to_string(counter).unwrap(), "prepare\n");
}

#[test]
fn a_carried_wait_without_runner_release_has_no_release_judgment() {
    let bundle = nested_repair_tree(Some("new"), None);
    let counter = bundle.execution_root().join("calls");
    nested_repair_wait(&bundle, &Home::new(), &counter, "work", None);
}

// SC-WFROUTE-1: the answered carried wait continues the same nested run in a new attempt from
// `ask`, which receives the answers, with element 1 and nothing before `ask` run again; `work`
// then fails into a carried repair wait, and the retry continues that failed stage in place, its
// succeeded `prep` inherited, until the root exits with its outcome.
#[test]
fn a_carried_wait_continues_its_nested_run_in_place() {
    let bundle = asking_tree_with_workspaces(true);
    let fixture = bundle.fixture_dir();
    let run = answered_nested_run_at(&bundle, &fixture, "walkthrough");
    let nested = nested_run(&run, 2);
    assert_eq!(attempt_count(&nested), 1);

    fs::remove_file(fixture.join("verdict-ask-b")).unwrap();
    fs::write(fixture.join("fail-work-b"), "").unwrap();
    let terminal = completed(&super::workflow_continue::resume(&run));
    assert_eq!(terminal["outcome"], "waiting", "{terminal}");

    // The same nested run took a second attempt from `ask`, which read the answers.
    assert_eq!(ordinals_of(&run.join("children/outer/000002")), ["000001"]);
    assert_eq!(attempt_count(&nested), 2);
    let resumed = attempt_result(&nested, 2);
    assert_eq!(resumed["continuation"]["reason"], "resume", "{resumed}");
    assert_eq!(
        resumed["continuation"]["reexecutedSteps"],
        serde_json::json!(["ask", "work"]),
        "{resumed}"
    );
    assert_eq!(
        read_json(&fixture.join("answers-ask-b")),
        serde_json::json!({"1": "left"})
    );
    assert!(!fixture.join("answers-ask-a").exists());
    assert_eq!(
        fs::read_to_string(fixture.join("stages.log")).unwrap(),
        "ask a\nwork a\nask b\nask b\nwork b\n"
    );
    assert_eq!(
        ordinals_of(&nested.join("children/ask")),
        ["000001", "000002"]
    );

    // The answer wait is gone from both runs; the root now carries `work`'s repair wait.
    let path = serde_json::json!(["outer", {"item": 2}, "work"]);
    assert_eq!(run_record(&run)["position"], path);
    let (wait, nested_wait) = carried_waits(&run, 2);
    assert_eq!(wait["kind"], "repair", "{wait}");
    assert_eq!(wait["step"], path, "{wait}");
    assert_eq!(wait["then"], "outer", "{wait}");
    assert_eq!(
        wait["payload"]["child"], "children/outer/000002/000001/children/work/000001",
        "{wait}"
    );
    assert_eq!(nested_wait["step"], serde_json::json!(["work"]));

    // The retry continues the failed stage in place; `prep` is not run again.
    fs::remove_file(fixture.join("fail-work-b")).unwrap();
    let output = super::workflow_run_control::run_control(None, "retry", &run, &[]);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let terminal = last_document(&output);
    assert_eq!(terminal["outcome"], "succeeded", "{terminal}");
    let record = run_record(&run);
    assert_eq!(record["state"], "exited", "{record}");
    assert_eq!(record["outcome"], "landed", "{record}");
    assert!(!run.join("wait.json").exists());
    assert!(!nested.join("wait.json").exists());
    assert_eq!(ordinals_of(&run.join("children/outer/000002")), ["000001"]);
    assert_eq!(ordinals_of(&run.join("children/outer/000001")), ["000001"]);
    assert_eq!(attempt_count(&nested), 3);
    let nested_record = run_record(&nested);
    assert_eq!(nested_record["state"], "exited", "{nested_record}");
    assert_eq!(nested_record["outcome"], "checked", "{nested_record}");
    let retried = attempt_result(&nested, 3);
    assert_eq!(retried["continuation"]["reason"], "retry", "{retried}");
    assert_eq!(
        retried["continuation"]["reexecutedSteps"],
        serde_json::json!(["work"]),
        "{retried}"
    );
    let stage = nested.join("children/work");
    assert_eq!(ordinals_of(&stage), ["000001"]);
    let stage = stage.join("000001");
    assert_eq!(attempt_count(&stage), 2);
    let stage_result = attempt_result(&stage, 2);
    assert_eq!(stage_result["continuation"]["reason"], "retry");
    assert_eq!(
        stage_result["continuation"]["reexecutedSteps"],
        serde_json::json!(["decide"]),
        "{stage_result}"
    );
    assert_eq!(
        fs::read_to_string(fixture.join("preps.log")).unwrap(),
        "prep a\nprep b\n"
    );
    assert_eq!(
        fs::read_to_string(fixture.join("stages.log")).unwrap(),
        "ask a\nwork a\nask b\nask b\nwork b\nwork b\nfinish -\n"
    );
}

// SC-WFROUTE-2: answering continues the same nested run at the decision step, which
// receives the answers and the inherited draft. Retrying from the preparation step
// starts a new decision stage while preserving the failed stage's record.
#[test]
fn a_carried_wait_continues_its_nested_run_at_another_step() {
    let bundle = decision_tree_with_workspaces(true);
    let fixture = bundle.fixture_dir();
    fs::write(fixture.join("verdict-prepareChange-b"), "blocked").unwrap();
    let terminal = completed(&create_nested(&bundle, "decision"));
    assert_eq!(terminal["outcome"], "waiting", "{terminal}");
    let run = fs::canonicalize(bundle.result("decision")).unwrap();
    let nested = nested_run(&run, 2);
    assert_eq!(attempt_count(&nested), 1);

    let path = serde_json::json!(["outer", {"item": 2}, "prepareChange"]);
    let (wait, nested_wait) = carried_waits(&run, 2);
    assert_eq!(run_record(&run)["position"], path);
    assert_eq!(wait["kind"], "answer", "{wait}");
    assert_eq!(wait["step"], path, "{wait}");
    assert_eq!(wait["then"], "outer", "{wait}");
    assert_eq!(wait["nestedThen"], "applyDecision", "{wait}");
    assert_eq!(nested_wait["then"], "applyDecision", "{nested_wait}");

    fs::write(fixture.join("fail-applyDecision-b"), "").unwrap();
    let answer = super::workflow_run_control::run_control(
        None,
        "answer",
        &run,
        &["--question", "1", "--text", "left", "--record-only"],
    );
    assert_eq!(answer.status.code(), Some(0), "{answer:?}");
    let terminal = completed(&super::workflow_continue::resume(&run));
    assert_eq!(terminal["outcome"], "waiting", "{terminal}");

    assert_eq!(ordinals_of(nested.parent().unwrap()), ["000001"]);
    assert_eq!(attempt_count(&nested), 2);
    let resumed = attempt_result(&nested, 2);
    assert_eq!(resumed["continuation"]["reason"], "resume", "{resumed}");
    assert_eq!(
        resumed["continuation"]["reexecutedSteps"],
        serde_json::json!(["applyDecision"]),
        "{resumed}"
    );
    assert_eq!(
        read_json(&fixture.join("answers-applyDecision-b")),
        serde_json::json!({"1": "left"})
    );
    assert_eq!(
        fs::read_to_string(fixture.join("draft-applyDecision-b")).unwrap(),
        "b needs a decision"
    );
    for stage in ["prepareChange-a", "prepareChange-b", "applyDecision-a"] {
        assert!(!fixture.join(format!("answers-{stage}")).exists());
    }
    assert_eq!(
        fs::read_to_string(fixture.join("stages.log")).unwrap(),
        "prepareChange a\napplyDecision a\nprepareChange b\napplyDecision b\n"
    );

    let path = serde_json::json!(["outer", {"item": 2}, "applyDecision"]);
    let (wait, nested_wait) = carried_waits(&run, 2);
    assert_eq!(run_record(&run)["position"], path);
    assert_eq!(wait["kind"], "repair", "{wait}");
    assert_eq!(wait["step"], path, "{wait}");
    assert_eq!(wait["then"], "outer", "{wait}");
    assert_eq!(wait["nestedThen"], "prepareChange", "{wait}");
    assert_eq!(nested_wait["then"], "prepareChange", "{nested_wait}");

    fs::remove_file(fixture.join("verdict-prepareChange-b")).unwrap();
    fs::remove_file(fixture.join("fail-applyDecision-b")).unwrap();
    let retry = super::workflow_run_control::run_control(None, "retry", &run, &[]);
    assert_eq!(retry.status.code(), Some(0), "{retry:?}");
    let terminal = last_document(&retry);
    assert_eq!(terminal["outcome"], "succeeded", "{terminal}");
    assert_eq!(run_record(&run)["outcome"], "landed");
    assert_eq!(ordinals_of(nested.parent().unwrap()), ["000001"]);
    assert_eq!(attempt_count(&nested), 3);
    let retried = attempt_result(&nested, 3);
    assert_eq!(retried["continuation"]["reason"], "retry", "{retried}");
    assert_eq!(
        retried["continuation"]["fromSteps"],
        serde_json::json!(["prepareChange"]),
        "{retried}"
    );
    let stage = nested.join("children/applyDecision");
    assert_eq!(ordinals_of(&stage), ["000001", "000002"]);
    let failed = stage.join("000001");
    assert_eq!(attempt_count(&failed), 1);
    assert_eq!(run_record(&failed)["outcome"], "failed");
    assert_eq!(run_record(&stage.join("000002"))["outcome"], "applied");
    assert_eq!(
        fs::read_to_string(fixture.join("stages.log")).unwrap(),
        "prepareChange a\napplyDecision a\nprepareChange b\napplyDecision b\nprepareChange b\napplyDecision b\nfinish -\n"
    );
}

fn decision_wait_answered(bundle: &TreeBundle, home: &Home) -> PathBuf {
    let original = bundle.execution_root();
    fs::write(original.join("verdict-prepareChange-b"), "blocked").unwrap();
    let mut create = isolated_command(&["workflow".into(), "run".into(), "create".into()]);
    create
        .arg("--path")
        .arg(bundle.source_root())
        .arg("--execution-root")
        .arg(original)
        .args(["--input-json", "parts", r#"[{"name":"a"},{"name":"b"}]"#])
        .arg("--json")
        .env("USEFUL_HOME", home.path());
    let terminal = completed(&signed_out(create));
    assert_eq!(terminal["outcome"], "waiting", "{terminal}");
    let wait = &terminal["wait"];
    assert_eq!(wait["kind"], "answer", "{wait}");
    assert_eq!(
        wait["step"],
        serde_json::json!(["outer", {"item": 2}, "prepareChange"]),
        "{wait}"
    );
    assert_eq!(wait["nestedThen"], "applyDecision", "{wait}");
    let run = PathBuf::from(terminal["runDirectory"].as_str().unwrap());
    let id = run.file_name().unwrap();

    let answer = super::workflow_run_control::run_control(
        Some(home),
        "answer",
        id,
        &["--question", "1", "--text", "left", "--record-only"],
    );
    assert_eq!(answer.status.code(), Some(0), "{answer:?}");
    run
}

#[test]
fn a_carried_answer_continues_a_fresh_nested_run_at_another_step() {
    let bundle = decision_tree();
    let home = Home::new();
    let run = decision_wait_answered(&bundle, &home);
    let id = run.file_name().unwrap();
    let original = bundle.execution_root();

    let replacement = tempfile::tempdir().unwrap();
    let execution = replacement.path();
    fs::write(execution.join("verdict-prepareChange-b"), "blocked").unwrap();
    let mut resume = control_command(Some(&home), "resume", id, &[]);
    resume.arg("--execution-root").arg(execution);
    let terminal = completed(&signed_out(resume));
    assert_eq!(terminal["outcome"], "succeeded", "{terminal}");
    assert_eq!(run_record(&run)["outcome"], "landed");
    assert_eq!(attempt_count(&run), 2);
    assert!(!run.join("wait.json").exists());

    let fresh = run.join("children/outer/000002/000002");
    assert_eq!(attempt_count(&fresh), 2);
    let replay = attempt_result(&fresh, 2);
    assert_eq!(replay["continuation"]["reason"], "resume", "{replay}");
    assert_eq!(
        replay["continuation"]["fromSteps"],
        serde_json::json!(["applyDecision"]),
        "{replay}"
    );
    assert_eq!(
        fs::read_to_string(original.join("stages.log")).unwrap(),
        "prepareChange a\napplyDecision a\nprepareChange b\n"
    );
    assert_eq!(
        fs::read_to_string(execution.join("stages.log")).unwrap(),
        "prepareChange b\napplyDecision b\nfinish -\n"
    );
    assert_eq!(
        read_json(&execution.join("answers-applyDecision-b")),
        serde_json::json!({"1": "left"})
    );
    assert_eq!(
        fs::read_to_string(execution.join("draft-applyDecision-b")).unwrap(),
        "b needs a decision"
    );
    assert!(!execution.join("answers-prepareChange-b").exists());
}

#[test]
fn a_carried_answer_waits_again_when_the_question_changes() {
    let bundle = decision_tree();
    let home = Home::new();
    let run = decision_wait_answered(&bundle, &home);
    let id = run.file_name().unwrap();
    let original = read_json(&run.join("wait.json"));

    let replacement = tempfile::tempdir().unwrap();
    let execution = replacement.path();
    let question = "1. may we publish b?";
    fs::write(execution.join("verdict-prepareChange-b"), "blocked").unwrap();
    fs::write(execution.join("question-prepareChange-b"), question).unwrap();
    let mut resume = control_command(Some(&home), "resume", id, &[]);
    resume.arg("--execution-root").arg(execution);
    let terminal = completed(&signed_out(resume));
    assert_eq!(terminal["outcome"], "waiting", "{terminal}");
    let wait = &terminal["wait"];
    assert_eq!(wait["kind"], "answer", "{wait}");
    assert_eq!(
        wait["step"],
        serde_json::json!(["outer", {"item": 2}, "prepareChange"]),
        "{wait}"
    );
    assert_eq!(wait["payload"]["questions"], question, "{wait}");
    assert_ne!(wait["since"], original["since"]);
    assert_eq!(attempt_count(&run), 2);
    assert_eq!(
        fs::read_to_string(execution.join("stages.log")).unwrap(),
        "prepareChange b\n"
    );
    assert!(!execution.join("answers-applyDecision-b").exists());

    let answer = super::workflow_run_control::run_control(
        Some(&home),
        "answer",
        id,
        &["--question", "1", "--text", "right", "--record-only"],
    );
    assert_eq!(answer.status.code(), Some(0), "{answer:?}");
    let mut resume = control_command(Some(&home), "resume", id, &[]);
    resume.arg("--execution-root").arg(execution);
    let terminal = completed(&signed_out(resume));
    assert_eq!(terminal["outcome"], "succeeded", "{terminal}");
    assert_eq!(run_record(&run)["outcome"], "landed");
    assert_eq!(
        read_json(&execution.join("answers-applyDecision-b")),
        serde_json::json!({"1": "right"})
    );
}

#[test]
fn a_nested_step_that_asks_after_receiving_an_answer_takes_its_own_answer() {
    let bundle = decision_tree();
    bundle.write_source(
        "part.yaml",
        &DECISION_TREE_PART.replace(
            "      applied: exit.checked",
            "      applied: exit.checked\n      blocked:\n        wait: answer\n        then: applyDecision",
        ),
    );
    let decision = asking_tree_stage(
        "applyDecision",
        "applied, blocked, failed",
        "applied",
        false,
    );
    bundle.write_source(
        "decision.yaml",
        &format!(
            "{decision}      questions:\n        kind: text\n        from: path\n        path: questions.txt\nexports:\n  questions:\n    ref: outputs.decide.questions\n"
        ),
    );
    let execution = bundle.execution_root();
    fs::write(execution.join("verdict-prepareChange-b"), "blocked").unwrap();
    fs::write(execution.join("verdict-applyDecision-b"), "blocked").unwrap();
    let question = "Which revision should be applied?";
    fs::write(execution.join("question-applyDecision-b"), question).unwrap();
    let name = "second-answer";
    let first = completed(&create_nested(&bundle, name));
    assert_eq!(first["outcome"], "waiting", "{first}");
    let run = fs::canonicalize(bundle.result(name)).unwrap();
    let nested = nested_run(&run, 2);
    let (wait, nested_wait) = carried_waits(&run, 2);
    assert_eq!(wait["kind"], "answer");
    assert_eq!(
        wait["step"],
        serde_json::json!(["outer", {"item": 2}, "prepareChange"])
    );
    assert_eq!(nested_wait["then"], "applyDecision");

    let answer = |text| {
        completed(&super::workflow_run_control::run_control(
            None,
            "answer",
            &run,
            &["--question", "1", "--text", text],
        ))
    };
    let second = answer("first choice");
    assert_eq!(second["outcome"], "waiting", "{second}");
    let (wait, nested_wait) = carried_waits(&run, 2);
    assert_eq!(wait["kind"], "answer");
    assert_eq!(
        wait["step"],
        serde_json::json!(["outer", {"item": 2}, "applyDecision"])
    );
    assert_eq!(wait["payload"]["questions"], question);
    assert_eq!(nested_wait["then"], "applyDecision");
    let seen = execution.join("answers-applyDecision-b");
    assert_eq!(read_json(&seen), serde_json::json!({"1": "first choice"}));

    fs::remove_file(execution.join("verdict-applyDecision-b")).unwrap();
    let last = answer("second choice");
    assert_eq!(last["outcome"], "succeeded", "{last}");
    assert_eq!(run_record(&run)["outcome"], "landed");
    assert_eq!(read_json(&seen), serde_json::json!({"1": "second choice"}));
    assert_eq!(attempt_count(&nested), 3);
    assert_eq!(ordinals_of(nested.parent().unwrap()), ["000001"]);
}

#[test]
fn a_carried_answer_does_not_reach_a_step_that_bypasses_its_wait() {
    let bundle = decision_tree();
    let home = Home::new();
    let run = decision_wait_answered(&bundle, &home);
    let id = run.file_name().unwrap();

    let replacement = tempfile::tempdir().unwrap();
    let execution = replacement.path();
    let mut resume = control_command(Some(&home), "resume", id, &[]);
    resume.arg("--execution-root").arg(execution);
    let terminal = completed(&signed_out(resume));
    assert_eq!(terminal["outcome"], "succeeded", "{terminal}");
    assert_eq!(run_record(&run)["outcome"], "landed");
    assert_eq!(attempt_count(&run), 2);
    assert_eq!(
        fs::read_to_string(execution.join("stages.log")).unwrap(),
        "prepareChange b\napplyDecision b\nfinish -\n"
    );
    assert!(!execution.join("answers-applyDecision-b").exists());
}

#[test]
fn a_carried_answer_survives_a_replacement_killed_after_it_replays() {
    let bundle = decision_tree();
    let home = Home::new();
    let run = decision_wait_answered(&bundle, &home);
    let id = run.file_name().unwrap();

    let second = tempfile::tempdir().unwrap();
    fs::write(second.path().join("verdict-prepareChange-b"), "blocked").unwrap();
    let mut resume = control_command(Some(&home), "resume", id, &[]);
    resume.arg("--execution-root").arg(second.path());
    kill_while_held(resume, &run, second.path(), "applyDecision-b");

    let third = tempfile::tempdir().unwrap();
    let execution = third.path();
    fs::write(execution.join("verdict-prepareChange-b"), "blocked").unwrap();
    let output = super::poll_until(
        "the abandoned run's resume",
        || {
            let mut resume = control_command(Some(&home), "resume", id, &[]);
            resume.arg("--execution-root").arg(execution);
            signed_out(resume)
        },
        |output| output.status.success(),
    );
    let terminal = completed(&output);
    assert_eq!(terminal["outcome"], "succeeded", "{terminal}");
    assert_eq!(run_record(&run)["outcome"], "landed");
    assert_eq!(
        read_json(&execution.join("answers-applyDecision-b")),
        serde_json::json!({"1": "left"})
    );
}

#[test]
fn a_carried_answer_survives_a_replacement_killed_while_it_prepares() {
    let bundle = decision_tree();
    let home = Home::new();
    let run = decision_wait_answered(&bundle, &home);
    let id = run.file_name().unwrap();

    let second = tempfile::tempdir().unwrap();
    fs::write(second.path().join("verdict-prepareChange-b"), "blocked").unwrap();
    let mut resume = control_command(Some(&home), "resume", id, &[]);
    resume.arg("--execution-root").arg(second.path());
    kill_while_held(resume, &run, second.path(), "prepareChange-b");

    let third = tempfile::tempdir().unwrap();
    let execution = third.path();
    fs::write(execution.join("verdict-prepareChange-b"), "blocked").unwrap();
    let output = super::poll_until(
        "the abandoned run's resume",
        || {
            let mut resume = control_command(Some(&home), "resume", id, &[]);
            resume.arg("--execution-root").arg(execution);
            signed_out(resume)
        },
        |output| output.status.success(),
    );
    let terminal = completed(&output);
    assert_eq!(terminal["outcome"], "succeeded", "{terminal}");
    assert_eq!(run_record(&run)["outcome"], "landed");
    assert_eq!(attempt_count(&run), 3);
    assert!(!run.join("wait.json").exists());
    let state = read_json(&run.join("state.json"));
    assert_eq!(state["attempts"][1]["state"], "interrupted", "{state}");
    assert_eq!(
        fs::read_to_string(execution.join("stages.log")).unwrap(),
        "prepareChange b\napplyDecision b\nfinish -\n"
    );
    assert_eq!(
        read_json(&execution.join("answers-applyDecision-b")),
        serde_json::json!({"1": "left"})
    );

    let nested = run.join("children/outer/000002/000002");
    assert_eq!(attempt_count(&nested), 3);
    let replay = attempt_result(&nested, 3);
    assert_eq!(replay["continuation"]["reason"], "resume", "{replay}");
    assert_eq!(
        replay["continuation"]["fromSteps"],
        serde_json::json!(["applyDecision"]),
        "{replay}"
    );
}

// The root's carried host wait, resolved by the host condition, continues the nested run
// in place from its waiting stage, and the nested run continues that stage's failed child
// in place, each attempt with reason `host`.
#[test]
fn a_carried_host_wait_continues_its_nested_run_and_failed_stage_in_place() {
    let bundle = nested_host_tree(NESTED_HOST_ROOT);
    let run = host_waiting_run(&bundle, "host-carried");
    let nested = run.join("children/outer/000001");
    fs::write(bundle.execution_root().join("exit-code"), "0").unwrap();
    let terminal = completed(&super::workflow_continue::resume(&run));
    assert_eq!(terminal["outcome"], "succeeded", "{terminal}");
    assert_eq!(terminal["result"]["continuation"]["reason"], "host");
    let record = run_record(&run);
    assert_eq!(record["outcome"], "landed", "{record}");
    assert!(!run.join("wait.json").exists());
    assert!(!nested.join("wait.json").exists());

    assert_eq!(ordinals_of(&run.join("children/outer")), ["000001"]);
    assert_eq!(attempt_count(&nested), 2);
    let resumed = attempt_result(&nested, 2);
    assert_eq!(resumed["continuation"]["reason"], "host", "{resumed}");
    assert_eq!(
        resumed["continuation"]["reexecutedSteps"],
        serde_json::json!(["build"]),
        "{resumed}"
    );
    let stage = nested.join("children/build");
    assert_eq!(ordinals_of(&stage), ["000001"]);
    let stage = stage.join("000001");
    assert_eq!(attempt_count(&stage), 2);
    let stage_result = attempt_result(&stage, 2);
    assert_eq!(
        stage_result["continuation"]["reason"], "host",
        "{stage_result}"
    );
    assert_eq!(
        stage_result["continuation"]["reexecutedSteps"],
        serde_json::json!(["decide"]),
        "{stage_result}"
    );
    assert_eq!(run_record(&stage)["outcome"], "planned");
}

// A carried wait whose `payload.child` lies under another run than the waiting element's
// nested run is refused before the root's wait is consumed: no attempt begins, no stage runs
// and both runs keep waiting.
#[test]
fn a_carried_wait_naming_another_run_is_refused() {
    let bundle = asking_tree();
    let execution = bundle.execution_root().to_owned();
    let run = answered_nested_run(&bundle, "misnamed");
    let path = run.join("wait.json");
    let mut wait = read_json(&path);
    wait["payload"]["child"] = "children/outer/000001/000001/children/ask/000001".into();
    let mut permissions = fs::metadata(&path).unwrap().permissions();
    std::os::unix::fs::PermissionsExt::set_mode(&mut permissions, 0o600);
    fs::set_permissions(&path, permissions).unwrap();
    fs::write(&path, serde_json::to_vec_pretty(&wait).unwrap()).unwrap();
    fs::remove_file(execution.join("verdict-ask-b")).unwrap();

    let output = super::workflow_continue::resume(&run);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let document = last_document(&output);
    assert_eq!(document["outcome"], "rejected", "{document}");
    assert_eq!(
        document["diagnostics"][0]["code"], "continuation_definition_invalid",
        "{document}"
    );
    assert_eq!(run_record(&run)["state"], "waiting");
    assert_eq!(read_json(&path), wait);
    assert_eq!(attempt_count(&run), 1);
    let nested = nested_run(&run, 2);
    assert_eq!(run_record(&nested)["state"], "waiting");
    assert!(nested.join("wait.json").exists());
    assert_eq!(attempt_count(&nested), 1);
    assert_eq!(
        fs::read_to_string(execution.join("stages.log")).unwrap(),
        "ask a\nwork a\nask b\n"
    );
}

// Withdrawing a root that carries a nested run's wait ends both runs `withdrawn` and removes
// both wait records, with no attempt begun.
#[test]
fn withdrawing_a_carried_wait_ends_the_nested_run_with_the_root() {
    let bundle = asking_tree();
    let run = answered_nested_run(&bundle, "withdrawn");
    assert_withdrawn_with_its_nested_run(&run, 2);
}

/// The rule of a `stop` wait the root carries from a nested run: the lift names the nested
/// step through the stop's own `payload.before`, since `then` is the root's.
fn carried_stop_rule() -> serde_json::Value {
    serde_json::json!({
        "source": "um",
        "event": ["control.lift"],
        "where": "event.run == run.id and event.payload.before == wait.payload.payload.before and event.payload.stop == wait.payload.at",
    })
}

/// The nested tree's run `name`, created with a stop before the nested step `check`, parked
/// before element 1's `check`: its directory and terminal document.
fn stopped_before_check(
    bundle: &TreeBundle,
    name: &str,
) -> (std::path::PathBuf, serde_json::Value) {
    let args = nested_args(bundle, name, &["--pause-before", "check"]);
    let terminal = completed(&isolated_command(&args).candidate_output().unwrap());
    assert_eq!(terminal["outcome"], "waiting", "{terminal}");
    (fs::canonicalize(bundle.result(name)).unwrap(), terminal)
}

// `create --pause-before` naming a nested step parks the nested run before element 1's `check`
// and the root carries the `stop` wait at the full path; `pause` accepts the nested step's id
// and refuses an unknown one, and once `unpause` resolves the wait, `resume` continues the same
// nested run at `check`, which starts again later in the run, and in element 2, without
// holding.
#[test]
fn a_stop_holds_a_nested_step_until_it_is_lifted() {
    let bundle = nested_tree();
    let execution = bundle.execution_root().to_owned();
    let (run, terminal) = stopped_before_check(&bundle, "stopped");

    let path = serde_json::json!(["outer", {"item": 1}, "check"]);
    let record = run_record(&run);
    assert_eq!(record["state"], "waiting", "{record}");
    // The root's position is the carried wait's path, not the last stage's.
    assert_eq!(record["position"], path, "{record}");
    let (wait, nested) = carried_waits(&run, 1);
    assert_eq!(terminal["wait"], wait, "{terminal}");
    assert_eq!(wait["kind"], "stop", "{wait}");
    assert_eq!(wait["step"], path, "{wait}");
    assert_eq!(wait["then"], "outer", "{wait}");
    assert_eq!(wait["rule"], carried_stop_rule(), "{wait}");
    let stop = read_json(&run.join("controls/0001-stop.json"));
    assert_eq!(
        wait["payload"],
        serde_json::json!({"by": stop["by"], "at": stop["at"], "payload": {"before": "check"}}),
        "{wait}"
    );
    assert_eq!(nested["step"], serde_json::json!(["check"]), "{nested}");
    assert_eq!(nested["then"], "check", "{nested}");
    assert_eq!(nested["payload"], wait["payload"], "{nested}");
    assert_eq!(run_record(&nested_run(&run, 1))["state"], "waiting");
    assert!(!run.join("children/outer/000002").exists());
    assert!(!nested_run(&run, 1).join("children/check").exists());
    let outer = super::workflow_run::result_step(&terminal, "outer");
    assert_eq!(outer["state"], "not_run", "{terminal}");
    assert_eq!(outer["detail"]["code"], "not_reached", "{terminal}");
    assert_eq!(
        fs::read_to_string(execution.join("stages.log")).unwrap(),
        "work a\n"
    );

    // A nested `workflow` step's id is one a stop may name; any other id is unknown.
    let control =
        |args: &[&str]| super::workflow_run_control::run_control(None, "pause", &run, args);
    super::workflow_run_control::refused(
        &control(&["--before", "check", "--reason", "again"]),
        "pause",
        "stop_in_force",
    );
    super::workflow_run_control::refused(
        &control(&["--before", "nothere", "--reason", "again"]),
        "pause",
        "step_unknown",
    );

    let output = super::workflow_run_control::run_control(None, "unpause", &run, &[]);
    let lifted = super::workflow_run_control::recorded_as(&output, "unpause", "recorded", &run);
    assert_eq!(
        lifted["control"]["wait"],
        format!("stop@{}", wait["since"].as_str().unwrap()),
        "{lifted}"
    );
    let lift = read_json(&run.join(lifted["control"]["path"].as_str().unwrap()));
    assert_eq!(
        lift["payload"],
        serde_json::json!({"before": "check", "stop": stop["at"]})
    );

    let terminal = completed(&super::workflow_continue::resume(&run));
    assert_eq!(terminal["outcome"], "succeeded", "{terminal}");
    let record = run_record(&run);
    assert_eq!(record["state"], "exited", "{record}");
    assert_eq!(record["outcome"], "landed", "{record}");
    let nested = nested_run(&run, 1);
    for directory in [&run, &nested] {
        assert!(!directory.join("wait.json").exists());
    }
    assert_eq!(ordinals_of(&run.join("children/outer/000001")), ["000001"]);
    assert_eq!(run_record(&nested)["outcome"], "checked");
    assert_eq!(attempt_count(&nested), 3);
    let resumed = attempt_result(&nested, 2);
    assert_eq!(resumed["continuation"]["reason"], "resume", "{resumed}");
    assert_eq!(
        fs::read_to_string(execution.join("stages.log")).unwrap(),
        "work a\ncheck a\nwork a\ncheck a\nwork b\ncheck b\nwork b\ncheck b\nfinish -\n"
    );

    // `--pause-before` naming no step of the tree's workflows is a usage error.
    let args = nested_args(&bundle, "stop-nowhere", &["--pause-before", "nothere"]);
    super::workflow_run::assert_usage_error(&args);
    assert!(!bundle.result("stop-nowhere").exists());
}

/// Withdrawing the root `run` carries a wait from element `item`'s nested run ends both runs
/// `withdrawn` and removes both wait records, with no attempt begun.
fn assert_withdrawn_with_its_nested_run(run: &Path, item: u64) {
    let output = super::workflow_run_control::run_control(None, "cancel", run, &[]);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let nested = nested_run(run, item);
    let attempts = attempt_count(&nested);
    for directory in [run, &nested] {
        let record = run_record(directory);
        assert_eq!(record["state"], "exited", "{record}");
        assert_eq!(record["outcome"], "withdrawn", "{record}");
        assert!(!directory.join("wait.json").exists());
    }
    assert_eq!(attempt_count(run), 1);
    assert_eq!(attempt_count(&nested), attempts);
}

// Withdrawing a root that carries a nested run's `stop` wait, whose payload names no child,
// ends the nested run at that element with the root.
#[test]
fn withdrawing_a_carried_stop_ends_the_nested_run_with_the_root() {
    let bundle = nested_tree();
    let (run, _) = stopped_before_check(&bundle, "stop-withdrawn");
    assert_withdrawn_with_its_nested_run(&run, 1);
}

/// The asking tree's root, published with a subject and a mirror that moves the issue to the
/// bound `Backlog` when the run is withdrawn.
fn mirrored_asking_root() -> String {
    let header = r#"schemaVersion: 1
name: nested
subject: ticket
bindings:
  backlog: {kind: linear.state, default: "Backlog"}
mirror:
  linear:
    issue: inputs.ticket
    onOutcome:
      withdrawn: {state: $backlog}
"#;
    NESTED_TREE_ROOT
        .replacen("schemaVersion: 1\n", header, 1)
        .replacen("inputs:\n", "inputs:\n  ticket:\n    kind: text\n", 1)
}

// A `withdraw` recorded while element 1's `ask` stage runs is honored once that stage has
// finished, before the nested step `work` starts: the nested run's attempt ends as a cancellation
// and the run `withdrawn`, the root's step ends `cancelled` with reason `user_request`, the root
// ends `withdrawn`, and the mirrored tree writes `onOutcome.withdrawn` once.
#[test]
fn a_withdrawal_is_honored_at_the_next_nested_step_boundary() {
    let bundle = asking_tree();
    bundle.write_source("workflow.yaml", &mirrored_asking_root());
    let home = super::workflow_definition::Home::new();
    let report = home.json(&["publish", bundle.source_root().to_str().unwrap()]);
    assert_eq!(report["outcome"], "published", "{report}");
    let definition = report["definition"]["id"].as_str().unwrap().to_owned();
    let stub = super::workflow_mirror::LinearStub::start();
    let execution = bundle.execution_root().to_owned();
    fs::write(execution.join("hold-ask-a"), "").unwrap();

    let command = |args: &[&str]| {
        let mut full = vec!["workflow".to_owned(), "run".to_owned()];
        full.extend(args.iter().map(|arg| (*arg).to_owned()));
        let mut command = isolated_command(&full);
        command.env("USEFUL_HOME", home.path());
        stub.point(&mut command);
        command
    };
    let execution_root = execution.to_str().unwrap().to_owned();
    let process = command(&[
        "create",
        &definition,
        "--execution-root",
        &execution_root,
        "--input-text",
        "ticket",
        "AUTO-7",
        "--input-json",
        "parts",
        r#"[{"name":"a"},{"name":"b"}]"#,
        "--json",
    ])
    .stdin(std::process::Stdio::null())
    .stdout(std::process::Stdio::piped())
    .stderr(std::process::Stdio::null())
    .spawn_buffered()
    .unwrap();
    /// Lets the held stage go if the test ends early, so its process never sleeps on.
    struct Release(std::path::PathBuf);
    impl Drop for Release {
        fn drop(&mut self) {
            let _ = fs::write(&self.0, "");
        }
    }
    let release = Release(execution.join("release-ask-a"));
    super::poll_until(
        "the nested stage's held step",
        || execution.join("held-ask-a").exists(),
        |held| *held,
    );
    let withdrawn = crate::poll_candidate(
        "the live run's withdraw",
        || command(&["cancel", "AUTO-7", "--control", "withdraw", "--json"]),
        |output| output.status.code() == Some(0),
    );
    let document = last_document(&withdrawn);
    assert_eq!(document["outcome"], "recorded", "{document}");
    let run = std::path::PathBuf::from(document["runDirectory"].as_str().unwrap());

    drop(release);
    let output = process.wait_with_output().unwrap();
    let terminal = last_document(&output);
    assert_eq!(terminal["result"]["outcome"], "cancelled", "{terminal}");
    let record = run_record(&run);
    assert_eq!(record["state"], "exited", "{record}");
    assert_eq!(record["outcome"], "withdrawn", "{record}");
    assert!(!run.join("wait.json").exists());
    for id in ["outer", "finish"] {
        let step = super::workflow_run::result_step(&terminal, id);
        assert_eq!(step["state"], "cancelled", "{terminal}");
        assert_eq!(step["detail"]["code"], "user_request", "{terminal}");
    }

    // The stage finished; the nested run ended before `work` started and no element followed.
    let nested = nested_run(&run, 1);
    let nested_record = run_record(&nested);
    assert_eq!(nested_record["state"], "exited", "{nested_record}");
    assert_eq!(nested_record["outcome"], "withdrawn", "{nested_record}");
    assert_eq!(attempt_count(&nested), 1);
    let nested_result = attempt_result(&nested, 1);
    assert_eq!(nested_result["outcome"], "cancelled", "{nested_result}");
    assert_eq!(
        read_json(&nested.join("children/ask/000001/run.json"))["outcome"],
        "asked"
    );
    assert!(!nested.join("children/work").exists());
    assert!(!run.join("children/outer/000002").exists());
    assert_eq!(
        fs::read_to_string(execution.join("stages.log")).unwrap(),
        "ask a\n"
    );

    let outcomes = super::workflow_mirror::mirror_writes(&run)
        .into_iter()
        .filter(|(name, _)| name.ends_with("-outcome.json"))
        .collect::<Vec<_>>();
    assert_eq!(outcomes.len(), 1, "{outcomes:?}");
    assert_eq!(outcomes[0].1["outcome"], "written", "{outcomes:?}");
    let updates = stub
        .bodies()
        .into_iter()
        .filter(|body| body["operationName"] == "UpdateIssueState")
        .count();
    assert_eq!(updates, 1);
}

/// The asking tree's run `name`, its root process killed while the nested stage `NAME-PART`
/// that `held` names holds, as the abandonment tests leave a run: its record `running` with
/// no lock holder. The hold is removed and the orphaned stage released, so a continuation
/// runs the stage through.
fn abandoned_while_held(bundle: &TreeBundle, name: &str, held: &str) -> std::path::PathBuf {
    let destination = bundle.result(name);
    kill_while_held(
        nested_command(bundle, name),
        &destination,
        &bundle.fixture_dir(),
        held,
    );
    let run = fs::canonicalize(&destination).unwrap();
    assert_eq!(run_record(&run)["state"], "running");
    run
}

/// Kills the run command while the named stage holds, then releases the orphaned stage.
fn kill_while_held(mut command: std::process::Command, run: &Path, fixture: &Path, held: &str) {
    fs::write(fixture.join(format!("hold-{held}")), "").unwrap();
    let mut live = command
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    super::poll_until(
        "the nested stage's held step",
        || fixture.join(format!("held-{held}")).exists() && crate::probe_run_ownership(run),
        |held| *held,
    );
    live.kill().unwrap();
    assert!(!live.wait().unwrap().success());
    fs::remove_file(fixture.join(format!("hold-{held}"))).unwrap();
    fs::write(fixture.join(format!("release-{held}")), "").unwrap();
}

fn abandoning_asking_tree() -> TreeBundle {
    let bundle = asking_tree();
    install_external_nested_controls(&bundle);
    bundle
}

fn install_external_nested_controls(bundle: &TreeBundle) {
    bundle.write_fixture_program(
        "bin/nested-step",
        &ASKING_TREE_PROGRAM.replace("fixture=.", "fixture=FIXTURE_DIR"),
    );
    bundle.write_fixture_program(
        "bin/stage",
        &NESTED_TREE_PROGRAM.replace("fixture=.", "fixture=FIXTURE_DIR"),
    );
}

/// `useful workflow run resume RUN --json` of the abandoned `run`, once the killed process's lock
/// is released and its orphaned step gone.
fn resumed_once_abandoned(run: &Path) -> std::process::Output {
    crate::poll_candidate(
        "the abandoned run's resume",
        || super::workflow_continue::resume_command(run),
        |output| output.status.success(),
    )
}

// resuming a root killed while element 1's nested stage `work` ran continues the same nested
// run in a new attempt from `work`, whose stage takes a new attempt in place; `ask` and
// element 1's nested run are not started again, and the root goes on to element 2 and exits
// with its outcome.
#[test]
fn resuming_an_abandoned_root_continues_its_running_nested_run_in_place() {
    let bundle = abandoning_asking_tree();
    let fixture = bundle.fixture_dir();
    let run = abandoned_while_held(&bundle, "abandoned-stage", "work-a");
    assert_eq!(
        run_record(&run)["position"],
        serde_json::json!(["outer", {"item": 1}, "work"])
    );
    let nested = nested_run(&run, 1);
    assert_eq!(run_record(&nested)["state"], "running");

    let output = resumed_once_abandoned(&run);
    let continuation = &super::workflow_continue::partition_event(&output)["continuation"];
    assert_eq!(continuation["reason"], "resume", "{continuation}");
    assert_eq!(continuation["fromSteps"], serde_json::json!(["outer"]));
    let terminal = completed(&output);
    assert_eq!(terminal["outcome"], "succeeded", "{terminal}");
    let record = run_record(&run);
    assert_eq!(record["state"], "exited", "{record}");
    assert_eq!(record["outcome"], "landed", "{record}");
    assert_eq!(record["attempts"], 2, "{record}");

    // The same nested run took a second attempt from `work`, inheriting `ask`.
    assert_eq!(ordinals_of(&run.join("children/outer/000001")), ["000001"]);
    assert_eq!(attempt_count(&nested), 2);
    let nested_record = run_record(&nested);
    assert_eq!(nested_record["state"], "exited", "{nested_record}");
    assert_eq!(nested_record["outcome"], "checked", "{nested_record}");
    let resumed = attempt_result(&nested, 2);
    assert_eq!(resumed["continuation"]["reason"], "resume", "{resumed}");
    assert_eq!(
        resumed["continuation"]["reexecutedSteps"],
        serde_json::json!(["work"]),
        "{resumed}"
    );
    // Its stage `work` took a new attempt in its own directory.
    let stage = nested.join("children/work");
    assert_eq!(ordinals_of(&stage), ["000001"]);
    assert_eq!(attempt_count(&stage.join("000001")), 2);
    assert_eq!(ordinals_of(&nested.join("children/ask")), ["000001"]);
    assert_eq!(
        fs::read_to_string(fixture.join("stages.log")).unwrap(),
        "ask a\nwork a\nwork a\nask b\nwork b\nfinish -\n"
    );
}

// A root abandoned once element 2's nested run has recorded its `answer` wait and before the
// root recorded its own enters the carried wait on `resume` and starts nothing; answered, it
// continues that nested run in place.
#[test]
fn resuming_an_abandoned_root_enters_the_wait_its_nested_run_recorded() {
    let bundle = abandoning_asking_tree();
    let fixture = bundle.fixture_dir();
    fs::write(fixture.join("verdict-ask-b"), "blocked").unwrap();
    let run = abandoned_while_held(&bundle, "abandoned-wait", "ask-b");
    let nested = nested_run(&run, 2);
    // The nested run, resumed on its own, records its wait as it would have before the root;
    // the root still reads `running` with `outer` running and no wait record.
    let waited = completed(&resumed_once_abandoned(&nested));
    assert_eq!(waited["outcome"], "waiting", "{waited}");
    assert_eq!(run_record(&nested)["state"], "waiting");
    assert_eq!(attempt_count(&nested), 2);
    assert_eq!(run_record(&run)["state"], "running");
    assert!(!run.join("wait.json").exists());
    let log = "ask a\nwork a\nask b\nask b\n";
    assert_eq!(fs::read_to_string(fixture.join("stages.log")).unwrap(), log);

    let terminal = completed(&super::workflow_continue::resume(&run));
    assert_eq!(terminal["outcome"], "waiting", "{terminal}");
    let path = serde_json::json!(["outer", {"item": 2}, "ask"]);
    let record = run_record(&run);
    assert_eq!(record["state"], "waiting", "{record}");
    assert_eq!(record["position"], path, "{record}");
    let (wait, nested_wait) = carried_waits(&run, 2);
    assert_eq!(terminal["wait"], wait, "{terminal}");
    assert_eq!(wait["kind"], "answer", "{wait}");
    assert_eq!(wait["step"], path, "{wait}");
    assert_eq!(wait["then"], "outer", "{wait}");
    assert_eq!(wait["rule"], answer_rule(), "{wait}");
    assert_eq!(
        wait["payload"]["child"], "children/outer/000002/000001/children/ask/000001",
        "{wait}"
    );
    assert_eq!(nested_wait["step"], serde_json::json!(["ask"]));
    // Nothing started: no stage, no nested attempt and no other element.
    assert_eq!(attempt_count(&run), 2);
    assert_eq!(attempt_count(&nested), 2);
    assert_eq!(ordinals_of(&run.join("children/outer/000002")), ["000001"]);
    assert_eq!(fs::read_to_string(fixture.join("stages.log")).unwrap(), log);

    fs::remove_file(fixture.join("verdict-ask-b")).unwrap();
    let terminal = completed(&super::workflow_run_control::run_control(
        None,
        "answer",
        &run,
        &["--text", "left"],
    ));
    assert_eq!(terminal["outcome"], "succeeded", "{terminal}");
    assert_eq!(run_record(&run)["outcome"], "landed");
    assert_eq!(attempt_count(&nested), 3);
    assert_eq!(
        read_json(&fixture.join("answers-ask-b")),
        serde_json::json!({"1": "left"})
    );
    assert_eq!(
        fs::read_to_string(fixture.join("stages.log")).unwrap(),
        format!("{log}ask b\nwork b\nfinish -\n")
    );
}

/// Publishes the asking tree's current source as the next revision of its definition.
fn publish_asking(
    bundle: &TreeBundle,
    home: &super::workflow_definition::Home,
) -> serde_json::Value {
    let report = home.json(&["publish", bundle.source_root().to_str().unwrap()]);
    assert_eq!(report["outcome"], "published", "{report}");
    report
}

/// A run of the published tree, by definition, whose element 2 stage ended `blocked`.
fn published_run_waiting_in_a_carried_answer() -> (
    TreeBundle,
    super::workflow_definition::Home,
    std::path::PathBuf,
) {
    publish_and_wait_for_a_carried_answer(asking_tree(), "ask")
}

fn publish_and_wait_for_a_carried_answer(
    bundle: TreeBundle,
    stage: &str,
) -> (TreeBundle, Home, PathBuf) {
    let named =
        NESTED_TREE_ROOT.replacen("schemaVersion: 1\n", "schemaVersion: 1\nname: asking\n", 1);
    bundle.write_source("workflow.yaml", &named);
    let home = super::workflow_definition::Home::new();
    let definition = publish_asking(&bundle, &home)["definition"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let execution = bundle.execution_root().to_owned();
    fs::write(execution.join(format!("verdict-{stage}-b")), "blocked").unwrap();
    let mut create = isolated_command(&[
        "workflow".to_owned(),
        "run".to_owned(),
        "create".to_owned(),
        definition,
        "--execution-root".to_owned(),
        execution.to_str().unwrap().to_owned(),
        "--input-json".to_owned(),
        "parts".to_owned(),
        r#"[{"name":"a"},{"name":"b"}]"#.to_owned(),
        "--json".to_owned(),
    ]);
    create.env("USEFUL_HOME", home.path());
    let terminal = completed(&create.candidate_output().unwrap());
    assert_eq!(terminal["outcome"], "waiting", "{terminal}");
    let predecessor = std::path::PathBuf::from(terminal["runDirectory"].as_str().unwrap());
    (bundle, home, predecessor)
}

#[test]
fn an_upgrade_refuses_a_missing_nested_wait_continuation_target() {
    let (bundle, home, predecessor) =
        publish_and_wait_for_a_carried_answer(decision_tree(), "prepareChange");
    let wait = read_json(&predecessor.join("wait.json"));
    assert_eq!(wait["nestedThen"], "applyDecision", "{wait}");
    let predecessor_record = run_record(&predecessor);
    let predecessor_id = predecessor_record["id"].as_str().unwrap();

    bundle.write_source(
        "part.yaml",
        &DECISION_TREE_PART.replace("applyDecision", "recordDecision"),
    );
    assert_eq!(publish_asking(&bundle, &home)["revision"]["n"], 2);
    let upgrade =
        super::workflow_run_control::run_control(Some(&home), "upgrade", predecessor_id, &[]);
    let refusal = super::workflow_run::tree_rejection(&upgrade);
    assert_eq!(
        refusal["diagnostics"][0]["code"], "wait_target_unresolved",
        "{refusal}"
    );
    assert_eq!(run_record(&predecessor)["state"], "waiting");
}

// `upgrade` of a root waiting in a carried `answer` wait is refused while the current
// revision's nested workflow no longer defines the waiting nested step; once it does, the
// successor waits with the same `step` path, and answered, it starts a fresh nested run at
// that element whose `ask` receives the answers, with element 1 not run again.
#[test]
fn an_upgrade_carries_a_nested_wait_and_starts_its_nested_run_afresh() {
    let (bundle, home, predecessor) = published_run_waiting_in_a_carried_answer();
    let publish = || publish_asking(&bundle, &home);
    let execution = bundle.execution_root().to_owned();
    let predecessor_id = run_record(&predecessor)["id"].as_str().unwrap().to_owned();
    let path = serde_json::json!(["outer", {"item": 2}, "ask"]);
    let wait = fs::read(predecessor.join("wait.json")).unwrap();
    let upgrade =
        || super::workflow_run_control::run_control(Some(&home), "upgrade", &predecessor_id, &[]);

    // Revision 2's nested workflow names the waiting step `query`.
    bundle.write_source(
        "part.yaml",
        &ASKING_TREE_PART
            .replacen("  ask:\n", "  query:\n", 1)
            .replacen("then: ask\n", "then: query\n", 1),
    );
    assert_eq!(publish()["revision"]["n"], 2);
    let refusal = super::workflow_run::tree_rejection(&upgrade());
    assert_eq!(
        refusal["command"], "useful workflow run upgrade",
        "{refusal}"
    );
    assert_eq!(
        refusal["diagnostics"][0]["code"], "wait_target_unresolved",
        "{refusal}"
    );
    assert_eq!(refusal["diagnostics"].as_array().unwrap().len(), 1);
    assert_eq!(run_record(&predecessor)["state"], "waiting");

    // Revision 3 defines `ask` again.
    bundle.write_source("part.yaml", &format!("{ASKING_TREE_PART}# revision 3\n"));
    assert_eq!(publish()["revision"]["n"], 3);
    let document = completed(&upgrade());
    assert_eq!(document["outcome"], "upgraded", "{document}");
    let successor = std::path::PathBuf::from(document["runDirectory"].as_str().unwrap());
    let record = run_record(&successor);
    assert_eq!(record["state"], "waiting", "{record}");
    assert_eq!(record["revision"], 3, "{record}");
    assert_eq!(record["position"], path, "{record}");
    assert_eq!(fs::read(successor.join("wait.json")).unwrap(), wait);
    assert_eq!(read_json(&successor.join("wait.json"))["step"], path);
    assert_eq!(run_record(&predecessor)["outcome"], "superseded");

    fs::remove_file(execution.join("verdict-ask-b")).unwrap();
    let terminal = completed(&super::workflow_run_control::run_control(
        Some(&home),
        "answer",
        record["id"].as_str().unwrap(),
        &["--text", "left"],
    ));
    assert_eq!(terminal["outcome"], "succeeded", "{terminal}");
    let record = run_record(&successor);
    assert_eq!(record["outcome"], "landed", "{record}");
    // Element 1 kept its imported run. Element 2 started a fresh nested run after its copy.
    assert_eq!(
        ordinals_of(&successor.join("children/outer")),
        ["000001", "000002"]
    );
    let second_element = successor.join("children/outer/000002");
    assert_eq!(ordinals_of(&second_element), ["000001", "000002"]);
    assert_eq!(attempt_count(&second_element.join("000001")), 1);
    assert_eq!(
        run_record(&second_element.join("000001"))["state"],
        "waiting"
    );
    let fresh = second_element.join("000002");
    assert_eq!(attempt_count(&fresh), 1);
    assert_eq!(run_record(&fresh)["outcome"], "checked");
    assert_eq!(
        read_json(&execution.join("answers-ask-b")),
        serde_json::json!({"1": "left"})
    );
    assert!(!execution.join("answers-ask-a").exists());
    assert_eq!(
        fs::read_to_string(execution.join("stages.log")).unwrap(),
        "ask a\nwork a\nask b\nask b\nwork b\nfinish -\n"
    );
    assert_eq!(attempt_count(&nested_run(&predecessor, 2)), 1);
}

#[test]
fn an_upgrade_replays_a_nested_answer_at_another_step() {
    let (bundle, home, predecessor) =
        publish_and_wait_for_a_carried_answer(decision_tree(), "prepareChange");
    bundle.write_source("part.yaml", &format!("{DECISION_TREE_PART}# revision 2\n"));
    assert_eq!(publish_asking(&bundle, &home)["revision"]["n"], 2);
    let predecessor_record = run_record(&predecessor);
    let upgrade = completed(&super::workflow_run_control::run_control(
        Some(&home),
        "upgrade",
        predecessor_record["id"].as_str().unwrap(),
        &[],
    ));
    assert_eq!(upgrade["outcome"], "upgraded", "{upgrade}");
    let successor = PathBuf::from(upgrade["runDirectory"].as_str().unwrap());
    let successor_record = run_record(&successor);
    let terminal = completed(&super::workflow_run_control::run_control(
        Some(&home),
        "answer",
        successor_record["id"].as_str().unwrap(),
        &["--question", "1", "--text", "left"],
    ));
    assert_eq!(terminal["outcome"], "succeeded", "{terminal}");
    assert_eq!(run_record(&successor)["outcome"], "landed");
    let second_element = successor.join("children/outer/000002");
    assert_eq!(ordinals_of(&second_element), ["000001", "000002"]);
    assert_eq!(attempt_count(&second_element.join("000001")), 1);
    assert_eq!(attempt_count(&second_element.join("000002")), 2);
    assert_eq!(
        fs::read_to_string(bundle.execution_root().join("stages.log")).unwrap(),
        "prepareChange a\napplyDecision a\nprepareChange b\nprepareChange b\napplyDecision b\nfinish -\n"
    );
}

// `upgrade` of a root waiting in a carried host wait carries the wait and its position, and
// the predecessor's nested run keeps its count; the successor's `resume` resolves the wait
// through the host condition with reason `host` and starts a fresh nested run at the step.
#[test]
fn an_upgrade_carries_a_nested_host_wait_and_starts_its_nested_run_afresh() {
    let bundle = nested_host_tree(&NESTED_HOST_ROOT.replacen(
        "schemaVersion: 1\n",
        "schemaVersion: 1\nname: hosting\n",
        1,
    ));
    let home = super::workflow_definition::Home::new();
    let publish = || {
        let report = home.json(&["publish", bundle.source_root().to_str().unwrap()]);
        assert_eq!(report["outcome"], "published", "{report}");
        report
    };
    let definition = publish()["definition"]["id"].as_str().unwrap().to_owned();
    let execution = bundle.execution_root().to_owned();
    let mut create = isolated_command(&[
        "workflow".to_owned(),
        "run".to_owned(),
        "create".to_owned(),
        definition,
        "--execution-root".to_owned(),
        execution.to_str().unwrap().to_owned(),
        "--json".to_owned(),
    ]);
    create.env("USEFUL_HOME", home.path());
    let terminal = completed(&create.candidate_output().unwrap());
    assert_eq!(terminal["wait"]["kind"], "host", "{terminal}");
    let predecessor = std::path::PathBuf::from(terminal["runDirectory"].as_str().unwrap());
    let predecessor_record = run_record(&predecessor);
    let wait = fs::read(predecessor.join("wait.json")).unwrap();
    let counted = serde_json::json!({"build.host_failed": 1});
    let predecessor_nested = predecessor.join("children/outer/000001");
    assert_eq!(run_record(&predecessor_nested)["edges"], counted);

    bundle.write_source("part.yaml", &format!("{NESTED_HOST_PART}# revision 2\n"));
    assert_eq!(publish()["revision"]["n"], 2);
    let document = completed(&super::workflow_run_control::run_control(
        Some(&home),
        "upgrade",
        predecessor_record["id"].as_str().unwrap(),
        &[],
    ));
    assert_eq!(document["outcome"], "upgraded", "{document}");
    let successor = std::path::PathBuf::from(document["runDirectory"].as_str().unwrap());
    let record = run_record(&successor);
    assert_eq!(record["state"], "waiting", "{record}");
    assert_eq!(record["position"], serde_json::json!(["outer", "build"]));
    assert_eq!(record["edges"], predecessor_record["edges"], "{record}");
    assert_eq!(fs::read(successor.join("wait.json")).unwrap(), wait);

    fs::write(execution.join("exit-code"), "0").unwrap();
    let terminal = completed(&super::workflow_continue::resume(&successor));
    assert_eq!(terminal["outcome"], "succeeded", "{terminal}");
    assert_eq!(terminal["result"]["continuation"]["reason"], "host");
    assert_eq!(run_record(&successor)["outcome"], "landed");
    // The successor ran a fresh nested run and stage after the imported run.
    let outer = successor.join("children/outer");
    assert_eq!(ordinals_of(&outer), ["000001", "000002"]);
    let imported = outer.join("000001");
    let imported_record = run_record(&imported);
    assert_eq!(imported_record["edges"], counted);
    assert_eq!(
        run_record(&imported.join("children/build/000001"))["parent"]["run"],
        imported_record["id"]
    );
    let fresh = outer.join("000002");
    assert_eq!(attempt_count(&fresh), 1);
    assert_eq!(attempt_count(&fresh.join("children/build/000001")), 1);
    assert_eq!(attempt_count(&predecessor_nested), 1);
    assert_eq!(run_record(&predecessor_nested)["edges"], counted);
}

// Withdrawing a successor on a carried wait ends it `withdrawn`, removes its wait record
// and leaves the imported nested run as evidence.
#[test]
fn withdrawing_a_successor_ends_a_carried_wait_it_imported() {
    let (bundle, home, predecessor) = published_run_waiting_in_a_carried_answer();
    let predecessor_id = run_record(&predecessor)["id"].as_str().unwrap().to_owned();
    bundle.write_source("part.yaml", &format!("{ASKING_TREE_PART}# revision 2\n"));
    assert_eq!(publish_asking(&bundle, &home)["revision"]["n"], 2);
    let document = completed(&super::workflow_run_control::run_control(
        Some(&home),
        "upgrade",
        &predecessor_id,
        &[],
    ));
    assert_eq!(document["outcome"], "upgraded", "{document}");
    let successor = std::path::PathBuf::from(document["runDirectory"].as_str().unwrap());
    assert_eq!(run_record(&successor)["state"], "waiting");
    let imported = nested_run(&successor, 2);
    let imported_record = run_record(&imported);
    assert_eq!(imported_record["state"], "waiting");

    let output = super::workflow_run_control::run_control(Some(&home), "cancel", &successor, &[]);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let record = run_record(&successor);
    assert_eq!(record["state"], "exited", "{record}");
    assert_eq!(record["outcome"], "withdrawn", "{record}");
    assert!(!successor.join("wait.json").exists());
    assert_eq!(run_record(&imported), imported_record);
    assert_eq!(attempt_count(&imported), 1);
    assert_eq!(attempt_count(&nested_run(&predecessor, 2)), 1);
}

// SC-STEPWS-4
#[test]
fn a_child_run_keeps_its_own_workspace_and_passes_it_to_the_next_stage() {
    let bundle = TreeBundle::new(
        "schemaVersion: 1
steps:
  first:
    kind: workflow
    workflow: first.yaml
    on: {succeeded: isolated, failed: exit.failed}
  isolated:
    kind: workflow
    workflow: isolated.yaml
    on: {succeeded: second, failed: exit.failed}
  second:
    kind: workflow
    workflow: second.yaml
    on: {succeeded: exit.succeeded, failed: exit.failed}
",
    );
    bundle.write_source(
        "first.yaml",
        "schemaVersion: 1
steps:
  make:
    kind: cmd
    workspace: new
    command: {argv: [touch, stage.txt]}
  skipped:
    kind: cmd
    workspace: new
    dependsOn: [make]
    condition: {disposition: {node: make, is: failed}}
    command: {argv: ['false']}
",
    );
    bundle.write_source(
        "isolated.yaml",
        "schemaVersion: 1
steps:
  write:
    kind: cmd
    workspace: none
    command: {argv: [sh, -c, 'test ! -e stage.txt && touch isolated.txt']}
",
    );
    bundle.write_source(
        "second.yaml",
        "schemaVersion: 1
steps:
  check:
    kind: cmd
    command: {argv: [sh, -c, 'test -f stage.txt && test ! -e root.txt && test ! -e isolated.txt']}
",
    );
    fs::write(bundle.execution_root().join("root.txt"), b"").unwrap();
    let directory = bundle.result("child-workspace");
    let output = isolated_command(&bundle.args(&directory))
        .candidate_output()
        .unwrap();
    assert_eq!(completed(&output)["outcome"], "succeeded");
    assert_eq!(run_record(&directory)["outcome"], "succeeded");
    assert!(
        directory
            .join("children/first/000001/workspaces/make/stage.txt")
            .is_file()
    );
    assert!(!directory.join("workspaces").exists());
}
