use serde_json::{Value, json};

use super::workflow_run::{RunBundle, run, workflow_run_schema};

fn run_conditions(source: &str, options: &[&str], exit: i32, outcome: &str) -> Value {
    let bundle = RunBundle::new(source);
    let mut args = bundle.args(&bundle.result("conditions"));
    args.push("--json".to_owned());
    args.extend(options.iter().map(|option| (*option).to_owned()));
    let output = run(&args);
    assert_eq!(
        output.status.code(),
        Some(exit),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let terminal: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(terminal["outcome"], outcome, "{terminal}");
    assert!(workflow_run_schema().is_valid(&terminal), "{terminal}");
    terminal["result"].clone()
}

fn node<'a>(nodes: &'a Value, id: &str) -> &'a Value {
    nodes
        .as_array()
        .unwrap()
        .iter()
        .find(|node| node["id"] == id)
        .unwrap_or_else(|| panic!("missing node {id} in {nodes}"))
}

#[test]
fn json_equality_ignores_member_order_and_numeric_spelling_but_keeps_array_order() {
    let result = run_conditions(
        r#"schemaVersion: 1
inputs:
  left: {kind: json}
  right: {kind: json}
steps:
  records:
    kind: cmd
    condition:
      equals: [{ref: inputs.left, pointer: /record}, {ref: inputs.right, pointer: /record}]
    command: {argv: ["true"]}
  arrays:
    kind: cmd
    condition:
      equals: [{ref: inputs.left, pointer: /array}, {ref: inputs.right, pointer: /array}]
    command: {argv: ["true"]}
"#,
        &[
            "--input-json",
            "left",
            r#"{"record":{"a":1,"b":true},"array":[1,2]}"#,
            "--input-json",
            "right",
            r#"{"record":{"b":true,"a":1.0},"array":[2,1]}"#,
        ],
        0,
        "succeeded",
    );
    assert_eq!(node(&result["steps"], "records")["state"], "succeeded");
    assert_eq!(node(&result["steps"], "arrays")["state"], "skipped");
}

#[test]
fn text_equality_is_exact_and_a_false_all_records_the_root_last() {
    let result = run_conditions(
        r#"schemaVersion: 1
inputs:
  request: {kind: text}
steps:
  exact:
    kind: cmd
    condition:
      equals: [{ref: inputs.request}, {value: " Ready é"}]
    command: {argv: ["true"]}
  trimmed:
    kind: cmd
    condition:
      equals: [{ref: inputs.request}, {value: "Ready é"}]
    command: {argv: ["true"]}
  decomposed:
    kind: cmd
    condition:
      equals: [{ref: inputs.request}, {value: " Ready e\u0301"}]
    command: {argv: ["true"]}
  folded:
    kind: cmd
    condition:
      all:
        - equals: [{ref: inputs.request}, {value: " Ready é"}]
        - equals: [{ref: inputs.request}, {value: " ready é"}]
    command: {argv: ["true"]}
"#,
        &["--input-text", "request", " Ready é"],
        0,
        "succeeded",
    );
    let steps = &result["steps"];
    assert_eq!(node(steps, "exact")["state"], "succeeded");
    for id in ["trimmed", "decomposed", "folded"] {
        let skipped = node(steps, id);
        assert_eq!(skipped["state"], "skipped", "{skipped}");
        assert_eq!(skipped["detail"]["code"], "condition_false");
    }
    assert_eq!(
        node(steps, "folded")["detail"]["evaluatedPredicates"],
        json!([
            {"path": "/all/0", "result": true},
            {"path": "/all/1", "result": false},
            {"path": "", "result": false},
        ])
    );
}

#[test]
fn exists_decodes_pointer_escapes_and_any_short_circuits_a_missing_pointer() {
    let result = run_conditions(
        r#"schemaVersion: 1
inputs:
  request: {kind: json}
steps:
  escaped:
    kind: cmd
    condition:
      exists: {ref: inputs.request, pointer: /a~1b/m~0n}
    command: {argv: ["true"]}
  leadingZero:
    kind: cmd
    condition:
      exists: {ref: inputs.request, pointer: /array/01}
    command: {argv: ["true"]}
  dash:
    kind: cmd
    condition:
      exists: {ref: inputs.request, pointer: /array/-}
    command: {argv: ["true"]}
  shortCircuit:
    kind: cmd
    condition:
      any:
        - exists: {ref: inputs.request, pointer: /a~1b/m~0n}
        - equals: [{ref: inputs.request, pointer: /missing}, {value: null}]
    command: {argv: ["true"]}
"#,
        &[
            "--input-json",
            "request",
            r#"{"a/b":{"m~n":null},"array":[0,1]}"#,
        ],
        0,
        "succeeded",
    );
    let steps = &result["steps"];
    for id in ["escaped", "shortCircuit"] {
        let step = node(steps, id);
        assert_eq!(step["state"], "succeeded", "{step}");
    }
    for id in ["leadingZero", "dash"] {
        let step = node(steps, id);
        assert_eq!(step["state"], "skipped", "{step}");
        assert_eq!(step["detail"]["code"], "condition_false");
    }
}

#[test]
fn disposition_conditions_can_release_steps_after_advisory_failure_and_blocking() {
    let result = run_conditions(
        r#"schemaVersion: 1
steps:
  fails:
    kind: cmd
    failurePolicy: advisory
    command: {argv: ["false"]}
    outputs:
      value: {kind: text, from: path, path: value.txt}
  blocked:
    kind: cmd
    failurePolicy: advisory
    inputs:
      value: {ref: outputs.fails.value}
    command: {argv: ["true"]}
  observeFailed:
    kind: cmd
    condition:
      disposition: {node: fails, is: failed}
    command: {argv: ["true"]}
  observeBlocked:
    kind: cmd
    condition:
      disposition: {node: blocked, is: blocked}
    command: {argv: ["true"]}
"#,
        &[],
        0,
        "succeeded",
    );
    let steps = &result["steps"];
    for (id, state) in [
        ("fails", "failed"),
        ("blocked", "blocked"),
        ("observeFailed", "succeeded"),
        ("observeBlocked", "succeeded"),
    ] {
        assert_eq!(node(steps, id)["state"], state, "{steps}");
    }
}

#[test]
fn a_skipped_step_satisfies_depends_on_but_does_not_supply_its_output() {
    let result = run_conditions(
        r#"schemaVersion: 1
steps:
  first:
    kind: cmd
    command: {argv: ["true"]}
  producer:
    kind: cmd
    condition:
      disposition: {node: first, is: failed}
    command: {argv: ["true"]}
    outputs:
      value: {kind: text, from: path, path: value.txt}
  dependent:
    kind: cmd
    dependsOn: [producer]
    command: {argv: ["true"]}
  consumer:
    kind: cmd
    failurePolicy: advisory
    inputs:
      value: {ref: outputs.producer.value}
    command: {argv: ["true"]}
"#,
        &[],
        0,
        "succeeded",
    );
    let steps = &result["steps"];
    assert_eq!(node(steps, "producer")["state"], "skipped");
    assert_eq!(node(steps, "dependent")["state"], "succeeded");
    let consumer = node(steps, "consumer");
    assert_eq!(consumer["state"], "blocked");
    assert_eq!(
        consumer["detail"]["prerequisites"],
        json!([{"kind": "body", "ref": "outputs.producer.value"}])
    );
}

#[test]
fn an_unavailable_condition_output_blocks_a_required_step_and_fails_the_run() {
    let result = run_conditions(
        r#"schemaVersion: 1
steps:
  first:
    kind: cmd
    command: {argv: ["true"]}
  producer:
    kind: cmd
    condition:
      disposition: {node: first, is: failed}
    command: {argv: ["true"]}
    outputs:
      value: {kind: text, from: path, path: value.txt}
  consumer:
    kind: cmd
    condition:
      equals: [{ref: outputs.producer.value}, {value: go}]
    command: {argv: ["true"]}
"#,
        &[],
        1,
        "failed",
    );
    let steps = &result["steps"];
    assert_eq!(node(steps, "producer")["state"], "skipped");
    let consumer = node(steps, "consumer");
    assert_eq!(consumer["state"], "blocked");
    assert_eq!(consumer["detail"]["code"], "prerequisites_unsatisfied");
    assert_eq!(
        consumer["detail"]["prerequisites"],
        json!([{"kind": "condition", "ref": "outputs.producer.value"}])
    );
    assert_eq!(result["primaryIssue"]["node"]["id"], "consumer");
}

#[test]
fn a_required_producer_failure_blocks_its_guarded_body_consumer() {
    let result = run_conditions(
        r#"schemaVersion: 1
steps:
  producer:
    kind: cmd
    command: {argv: ["false"]}
    outputs:
      value: {kind: text, from: path, path: value.txt}
  consumer:
    kind: cmd
    condition:
      disposition: {node: producer, is: succeeded}
    inputs:
      value: {ref: outputs.producer.value}
    command: {argv: ["true"]}
  unreached:
    kind: cmd
    command: {argv: ["true"]}
finalizers:
  observeNotRun:
    kind: cmd
    when: [failed]
    condition:
      disposition: {node: unreached, is: not_run}
    command: {argv: ["true"]}
"#,
        // With one slot, the producer runs before the independent `unreached` step.
        &["--max-parallel=1"],
        1,
        "failed",
    );
    let steps = &result["steps"];
    assert_eq!(node(steps, "producer")["state"], "failed");
    let consumer = node(steps, "consumer");
    assert_eq!(consumer["state"], "blocked");
    assert_eq!(
        consumer["detail"]["prerequisites"],
        json!([{"kind": "body", "ref": "outputs.producer.value"}])
    );
    assert_eq!(result["primaryIssue"]["node"]["id"], "producer");
    assert_eq!(node(steps, "unreached")["state"], "not_run");
    assert_eq!(
        node(&result["finalization"]["finalizers"], "observeNotRun")["state"],
        "succeeded"
    );
}
