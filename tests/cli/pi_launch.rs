use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fs::{self, File};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use serde_json::{Value, json};

use crate::CandidateCommand as _;
use crate::claude_code_harness::{ClaudeCodeScript, ClaudeCodeStandIn};
use crate::harness::{
    PiScript, PiStandIn, RecordedLaunch, assert_exit, only_recorded_launch, pi_extension_config,
};
use crate::workflow_run::{
    RunBundle, fixture_path_with_host_tools, response_agent_source, result_json,
};

const DIAGNOSTICS: &str = "attempts/000001/diagnostics/pi-json-v1";
const INPUT_EXTENSION: &str = "pi-json-v1-input-extension.ts";
const RESULT_EXTENSION: &str = "pi-json-v1-result-extension.ts";
const PROMPT_LIMIT: usize = 1024 * 1024;

fn response_bundle(system_prompt: &str, message: &str) -> RunBundle {
    let bundle = RunBundle::new(response_agent_source());
    write_prompts(&bundle, system_prompt, message);
    bundle
}

fn write_prompts(bundle: &RunBundle, system_prompt: &str, message: &str) {
    bundle.write_source("system.md", system_prompt);
    bundle.write_source("message.md", message);
}

fn run(pi: &PiStandIn, bundle: &RunBundle, code: i32) -> PathBuf {
    let destination = bundle.result("run");
    let output = pi.command(bundle, &destination).candidate_output().unwrap();
    assert_exit(&output, code);
    let terminal: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(terminal.get("result").is_some(), "{terminal}");
    destination
}

fn only_launch(pi: &PiStandIn) -> RecordedLaunch {
    only_recorded_launch(pi.launches())
}

fn only_directory(directory: &Path) -> PathBuf {
    let mut entries = fs::read_dir(directory).unwrap();
    let child = entries.next().unwrap().unwrap().path();
    assert!(entries.next().is_none());
    assert!(child.is_dir());
    child
}

fn argument_path(path: &Path) -> &str {
    assert!(path.is_absolute(), "{path:?}");
    path.to_str().unwrap()
}

fn attached_source(result: bool) -> String {
    let source = response_agent_source().replace(
        "          - file: message.md\n",
        "          - file: message.md\n        attachments:\n          - file: first.txt\n          - file: second.txt\n",
    );
    if result {
        source
            .replace("        kind: text\n", "        kind: json\n")
            .replace(
                "        from: agent_response\n",
                "        from: agent_result\n        schema: result.schema.json\n",
            )
    } else {
        source
    }
}

fn assert_launch_arguments(result: bool) {
    let script = PiScript {
        capture_launch_files: true,
        ..PiScript::response()
    };
    let pi = PiStandIn::new(&script);
    let bundle = RunBundle::new(&attached_source(result));
    write_prompts(&bundle, "system instructions", "short message");
    let attachments = [b"first\n".as_slice(), b"second\x00\xff".as_slice()];
    bundle.write_source("first.txt", attachments[0]);
    bundle.write_source("second.txt", attachments[1]);
    if result {
        bundle.write_source(
            "result.schema.json",
            r#"{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object","properties":{"count":{"type":"integer"}},"required":["count"],"additionalProperties":false}"#,
        );
    }
    let destination = run(&pi, &bundle, i32::from(result));
    if result {
        assert_eq!(
            result_json(&destination)["steps"][0]["detail"]["code"],
            "missing_result"
        );
    }

    let launch = only_launch(&pi);
    let session =
        only_directory(&fs::canonicalize(destination.join(DIAGNOSTICS)).unwrap()).join("session");
    let extension_arg = Path::new(&launch.arguments[12]);
    let staging = extension_arg.parent().unwrap();
    let input_extension = staging.join(INPUT_EXTENSION);
    let result_extension = staging.join(RESULT_EXTENSION);
    let attachment_directory = staging.parent().unwrap().join("attachments");
    let first = format!("@{}", argument_path(&attachment_directory.join("000000")));
    let second = format!("@{}", argument_path(&attachment_directory.join("000001")));
    let mut expected = vec![
        "--mode",
        "json",
        "--approve",
        "--session-dir",
        argument_path(&session),
        "--model",
        "fixture/model",
        "--thinking",
        "off",
        "--append-system-prompt",
        "system instructions",
        "--extension",
        argument_path(&input_extension),
    ];
    if result {
        expected.extend(["--extension", argument_path(&result_extension)]);
    }
    expected.extend([first.as_str(), second.as_str(), "\nshort message"]);
    assert_eq!(launch.arguments, expected);
    for (index, expected) in attachments.iter().enumerate() {
        assert_eq!(
            fs::read(launch.directory.join(format!("attachment-{index}"))).unwrap(),
            *expected
        );
    }
}

#[test]
fn response_launch_passes_exact_arguments_and_attachment_bytes() {
    assert_launch_arguments(false);
}

#[test]
fn response_launch_forwards_every_thinking_level_with_the_configured_model() {
    for (index, thinking) in ["off", "minimal", "low", "medium", "high", "xhigh", "max"]
        .into_iter()
        .enumerate()
    {
        let model = format!("future-provider/unknown-model-{index}");
        let source = response_agent_source()
            .replace("model: fixture/model", &format!("model: {model}"))
            .replace("thinking: off", &format!("thinking: {thinking}"));
        let pi = PiStandIn::new(&PiScript::response());
        let bundle = RunBundle::new(&source);
        write_prompts(&bundle, "system instructions", "short message");
        let destination = run(&pi, &bundle, 0);

        assert_eq!(result_json(&destination)["outcome"], "succeeded");
        let launch = only_launch(&pi);
        let forwarded = launch
            .arguments
            .windows(2)
            .filter(|pair| pair[0] == "--model" || pair[0] == "--thinking")
            .map(|pair| pair.iter().map(|arg| arg.to_str().unwrap()).collect())
            .collect::<Vec<Vec<_>>>();
        assert_eq!(forwarded, [["--model", &model], ["--thinking", thinking]]);
    }
}

#[test]
fn response_launch_escapes_agent_dir_in_model_and_system_prompt() {
    let pi = PiStandIn::new(&PiScript {
        capture_launch_files: true,
        ..PiScript::response()
    });
    let source = response_agent_source().replace("model: fixture/model", "model: --agent-dir");
    let bundle = RunBundle::new(&source);
    write_prompts(&bundle, "--agent-dir", "short message");
    run(&pi, &bundle, 0);

    let launch = only_launch(&pi);
    assert!(
        launch
            .arguments
            .windows(2)
            .any(|pair| pair[0] == "--model" && pair[1] == "--AGENT-DIR")
    );
    assert!(!launch.arguments.iter().any(|arg| arg == "--agent-dir"));
    let prompt_argument = launch
        .arguments
        .windows(2)
        .find(|pair| pair[0] == "--append-system-prompt")
        .unwrap()[1]
        .to_str()
        .unwrap();
    let config = pi_extension_config(&launch.directory.join("input-extension.ts"));
    assert_eq!(config["systemPrompt"]["marker"], prompt_argument);
    assert_eq!(
        fs::read(launch.directory.join("systemPrompt")).unwrap(),
        b"--agent-dir"
    );
}

#[test]
fn result_launch_inserts_the_result_extension_before_attachments() {
    assert_launch_arguments(true);
}

#[test]
fn agent_inputs_compose_file_named_and_upstream_parts_in_order() {
    let pi = PiStandIn::new(&PiScript {
        capture_launch_files: true,
        ..PiScript::response()
    });
    let claude = ClaudeCodeStandIn::new(&ClaudeCodeScript::response());
    let bundle = RunBundle::new(
        r#"schemaVersion: 1
inputs:
  request: {kind: text}
  evidence: {kind: attachments}
agentProfiles:
  pi:
    harness: {kind: pi, config: {model: fixture/model, thinking: off}}
  claude:
    harness: {kind: claude_code, config: {model: fixture/claude, effort: low}}
steps:
  p:
    kind: cmd
    command: {argv: [sh, -c, 'printf "upstream response" > response.txt']}
    outputs:
      response: {kind: text, from: path, path: response.txt}
  j:
    kind: cmd
    command:
      argv: [sh, -c, 'printf ''{ "z": 2, "a": 1 }'' > result.json']
    outputs:
      result: {kind: json, from: path, path: result.json, schema: result.schema.json}
  f:
    kind: cmd
    command: {argv: [sh, -c, 'printf "\211PNG\r\n\032\n" > image.bin']}
    outputs:
      file: {kind: file, from: path, path: image.bin, mediaType: image/png}
  compose:
    kind: agent
    agent:
      profile: pi
      systemPrompt: system.md
      message:
        text:
          - file: message.md
          - ref: inputs.request
          - ref: outputs.p.response
        attachments:
          - file: static.bin
          - ref: inputs.evidence
          - ref: outputs.j.result
          - ref: outputs.f.file
  verifyMediaType:
    kind: agent
    agent:
      profile: claude
      systemPrompt: system.md
      message:
        text: [{file: message.md}]
        attachments: [{ref: outputs.f.file}]
"#,
    );
    write_prompts(&bundle, "system instructions", "static message");
    bundle.write_source("static.bin", b"static\x00");
    bundle.write_source(
        "result.schema.json",
        br#"{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object"}"#,
    );
    let evidence = bundle.initial_cwd().join("evidence.txt");
    fs::write(&evidence, b"named attachment\n").unwrap();
    let destination = bundle.result("composed-inputs");
    let output = claude
        .command_with_args(
            &bundle,
            bundle.args(&destination),
            &[
                "--input-text".to_owned(),
                "request".to_owned(),
                "named request".to_owned(),
                "--input-attachment".to_owned(),
                "evidence".to_owned(),
                "text/plain".to_owned(),
                evidence.to_str().unwrap().to_owned(),
            ],
        )
        .env(
            "PATH",
            fixture_path_with_host_tools(&[pi.path_directory(), claude.path_directory()]),
        )
        .candidate_output()
        .unwrap();
    assert_exit(&output, 0);

    let launch = only_launch(&pi);
    assert_eq!(
        launch.arguments.last().unwrap(),
        "\nstatic message\n\nnamed request\n\nupstream response"
    );
    for (index, expected) in [
        b"static\x00".as_slice(),
        b"named attachment\n".as_slice(),
        br#"{"a":1,"z":2}"#.as_slice(),
        b"\x89PNG\r\n\x1a\n".as_slice(),
    ]
    .iter()
    .enumerate()
    {
        assert_eq!(
            fs::read(launch.directory.join(format!("attachment-{index}"))).unwrap(),
            *expected
        );
    }
    assert!(!launch.directory.join("attachment-4").exists());

    // Pi gets only paths. Claude Code's native image block exposes the media type.
    let launch = only_recorded_launch(claude.launches());
    let input: Value =
        serde_json::from_slice(&fs::read(launch.directory.join("stdin.jsonl")).unwrap()).unwrap();
    assert_eq!(
        input["message"]["content"][1],
        json!({"type": "image", "source": {
            "type": "base64", "media_type": "image/png", "data": "iVBORw0KGgo="
        }})
    );
}

#[test]
fn launch_narrows_the_environment_disconnects_stdin_and_uses_a_fresh_process_group() {
    let pi = PiStandIn::new(&PiScript::response());
    let source = response_agent_source()
        .replace(
            "schemaVersion: 1\n",
            "schemaVersion: 1\nenvironmentPassthrough: [FIXTURE_ALLOWED]\n",
        )
        .replace("    kind: agent\n", "    kind: agent\n    cwd: project\n");
    let bundle = RunBundle::new(&source);
    write_prompts(&bundle, "system", "prompt");
    let cwd = bundle.execution_root().join("project");
    fs::create_dir(&cwd).unwrap();
    let destination = bundle.result("environment");
    let stdin_path = bundle.initial_cwd().join("stdin");
    fs::write(&stdin_path, b"caller stdin must stay with useful").unwrap();

    let mut expected = BTreeMap::from([
        ("PATH", pi.path_directory().to_str().unwrap()),
        ("HOME", bundle.initial_cwd().to_str().unwrap()),
        ("USER", "fixture-user"),
        ("LOGNAME", "fixture-login"),
        ("LANG", "C"),
        ("LC_ALL", "C"),
        ("LC_CTYPE", "C"),
        ("TERM", "dumb"),
        ("TMPDIR", bundle.initial_cwd().to_str().unwrap()),
        ("FIXTURE_ALLOWED", "declared"),
    ]);
    let output = pi
        .command(&bundle, &destination)
        .env_clear()
        .envs(expected.clone())
        .env("FIXTURE_UNDECLARED", "withheld")
        .env("USEFUL_FIXTURE_PRIVATE", "reserved")
        .stdin(File::open(stdin_path).unwrap())
        .candidate_output()
        .unwrap();
    assert_exit(&output, 0);
    expected.insert("USEFUL_RUN_ACTOR", "none");
    let process = only_launch(&pi).process;
    assert_eq!(
        process.environment,
        expected
            .into_iter()
            .map(|(name, value)| (OsString::from(name), OsString::from(value)))
            .collect::<Vec<_>>()
    );
    assert!(process.stdin.is_empty());
    assert_eq!(Path::new(&process.cwd), fs::canonicalize(cwd).unwrap());
    assert_eq!(process.process_group, i32::try_from(process.pid).unwrap());
}

#[test]
fn agent_can_withhold_a_root_passthrough_variable() {
    let source = response_agent_source().replace(
        "schemaVersion: 1\n",
        "schemaVersion: 1\nenvironmentPassthrough: [FIXTURE_ALLOWED]\n",
    );
    for passthrough in ["", "    environmentPassthrough: []\n"] {
        let source = source.replace(
            "    kind: agent\n",
            &format!("    kind: agent\n{passthrough}"),
        );
        let bundle = RunBundle::new(&source);
        write_prompts(&bundle, "system", "message");
        let pi = PiStandIn::new(&PiScript::response());
        let output = pi
            .command(&bundle, &bundle.result("passthrough"))
            .env("FIXTURE_ALLOWED", "declared")
            .candidate_output()
            .unwrap();
        assert_exit(&output, 0);

        let launch = only_launch(&pi);
        let value = launch
            .process
            .environment
            .iter()
            .find(|(name, _)| name == "FIXTURE_ALLOWED")
            .map(|(_, value)| value.to_str().unwrap());
        assert_eq!(value, passthrough.is_empty().then_some("declared"));
    }
}

#[test]
fn attachment_limit_counts_every_splice_before_launch() {
    let source = response_agent_source()
        .replace("schemaVersion: 1\n", "schemaVersion: 1\ninputs:\n  evidence: {kind: attachments}\n")
        .replace(
            "          - file: message.md\n",
            "          - file: message.md\n        attachments:\n          - ref: inputs.evidence\n          - ref: inputs.evidence\n",
        );
    let bundle = RunBundle::new(&source);
    write_prompts(&bundle, "system", "message");
    let path = bundle.initial_cwd().join("member.txt");
    fs::write(&path, b"member").unwrap();
    let pi = PiStandIn::new(&PiScript::response());
    let destination = bundle.result("over-attachment-limit");
    let mut command = pi.command(&bundle, &destination);
    for _ in 0..129 {
        command.args([
            "--input-attachment",
            "evidence",
            "text/plain",
            path.to_str().unwrap(),
        ]);
    }
    let output = command.candidate_output().unwrap();
    assert_exit(&output, 1);

    let result = result_json(&destination);
    let step = &result["steps"][0];
    assert_eq!(step["state"], "failed", "{step}");
    assert_eq!(step["detail"]["phase"], "start");
    assert_eq!(step["detail"]["code"], "agent_attachment_count_limit");
    assert!(pi.launches().is_empty());
}

#[test]
fn option_and_attachment_shaped_messages_arrive_as_literal_messages() {
    for message in ["--help", "--", "@file"] {
        let pi = PiStandIn::new(&PiScript::response());
        let bundle = response_bundle("system", message);
        run(&pi, &bundle, 0);
        assert_eq!(
            only_launch(&pi).arguments.last().unwrap(),
            &OsString::from(format!("\n{message}"))
        );
    }
}

fn marker_identity<'a>(marker: &'a str, name: &str) -> &'a str {
    let identity = marker
        .strip_prefix("__scherzo_result_")
        .unwrap()
        .strip_suffix(name)
        .unwrap();
    assert_eq!(identity.len(), 32);
    assert!(identity.bytes().all(|byte| byte.is_ascii_hexdigit()));
    identity
}

fn write_project_prompt(bundle: &RunBundle, prompt: &str) {
    let project = bundle.execution_root().join(".pi");
    fs::create_dir(&project).unwrap();
    fs::write(project.join("APPEND_SYSTEM.md"), prompt).unwrap();
}

#[test]
fn large_prompts_use_invocation_markers_and_staged_files() {
    let pi = PiStandIn::new(&PiScript {
        capture_launch_files: true,
        ..PiScript::response()
    });
    let message = "m".repeat(64 * 1024 + 1);
    let system_prompt = "s".repeat(64 * 1024 + 1);
    let project_prompt = "project instructions";
    let bundle = response_bundle(&system_prompt, &message);
    write_project_prompt(&bundle, project_prompt);
    run(&pi, &bundle, 0);

    let launch = only_launch(&pi);
    let system_marker = launch.arguments[10].to_str().unwrap();
    let message_marker = launch.arguments.last().unwrap().to_str().unwrap();
    assert_eq!(
        marker_identity(system_marker, "_system_prompt__"),
        marker_identity(message_marker, "_message__")
    );
    let config = pi_extension_config(&launch.directory.join("input-extension.ts"));
    let combined = format!("{project_prompt}\n\n{system_prompt}");
    for (name, marker, text) in [
        ("systemPrompt", system_marker, combined),
        ("message", message_marker, message),
    ] {
        assert_eq!(config[name]["marker"], marker);
        assert_eq!(
            fs::read(launch.directory.join(name)).unwrap(),
            text.as_bytes(),
        );
    }
}

#[test]
fn oversized_combined_system_prompt_fails_before_launch() {
    let pi = PiStandIn::new(&PiScript::response());
    let system_prompt = "workflow";
    let bundle = response_bundle(system_prompt, "prompt");
    write_project_prompt(&bundle, &"p".repeat(PROMPT_LIMIT));
    let destination = run(&pi, &bundle, 1);

    assert!(pi.launches().is_empty());
    let result = result_json(&destination);
    assert_eq!(
        result["steps"][0]["detail"]["code"],
        "harness_input_too_large"
    );
    assert_eq!(
        result["steps"][0]["diagnostic"],
        json!({
            "harnessInput": "system_prompt",
            "limitBytes": PROMPT_LIMIT,
            "observedBytes": PROMPT_LIMIT + 2 + system_prompt.len(),
        })
    );
}

#[test]
fn two_steps_get_distinct_fresh_private_sessions() {
    let pi = PiStandIn::new(&PiScript::response());
    let source = response_agent_source().replace(
        "exports:\n",
        r#"  second:
    kind: agent
    dependsOn: [answer]
    agent:
      profile: local
      systemPrompt: system.md
      message:
        text:
          - file: message.md
exports:
"#,
    );
    let bundle = RunBundle::new(&source);
    write_prompts(&bundle, "system", "prompt");
    let destination = run(&pi, &bundle, 0);
    let diagnostic_root = fs::canonicalize(destination.join(DIAGNOSTICS)).unwrap();
    let [first, second] = pi.launches().try_into().unwrap();
    assert_ne!(first.process.pid, second.process.pid);
    assert_ne!(first.arguments[4], second.arguments[4]);

    let mut steps = BTreeSet::new();
    for launch in [first, second] {
        let session = Path::new(&launch.arguments[4]);
        assert!(session.is_absolute());
        assert!(session.ends_with("session"));
        let invocation = session.parent().unwrap();
        assert_eq!(invocation.parent().unwrap(), diagnostic_root);
        assert_eq!(
            fs::metadata(session).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert!(fs::read_dir(session).unwrap().next().is_none());
        let metadata: Value =
            serde_json::from_reader(File::open(invocation.join("metadata.json")).unwrap()).unwrap();
        assert_eq!(metadata["profile"], "PiJsonV1");
        assert_eq!(metadata["piVersion"], "0.84.2");
        assert_eq!(
            metadata["nativeSession"],
            json!({"relativeDirectory": "session", "formatVersion": 3})
        );
        steps.insert(metadata["stepId"].as_str().unwrap().to_owned());
    }
    assert_eq!(steps, BTreeSet::from(["answer".into(), "second".into()]));
}

#[test]
fn revoked_and_removed_executables_retain_spawn_diagnostics() {
    for (hook, error_category, errno) in [
        (r#"chmod 0600 "$0""#, "PermissionDenied", libc::EACCES),
        (r#"rm "$0""#, "NotFound", libc::ENOENT),
    ] {
        let pi = PiStandIn::with_capability_hook(&PiScript::response(), hook);
        let bundle = response_bundle("system", "prompt");
        let destination = run(&pi, &bundle, 1);
        assert!(pi.launches().is_empty());
        let result = result_json(&destination);
        let step = &result["steps"][0];
        assert_eq!(step["detail"]["code"], "harness_start_failed");
        assert!(step.get("diagnostic").is_none(), "{step}");

        let invocation = only_directory(&destination.join("attempts/000001/invocations"));
        let id = invocation.file_name().unwrap().to_str().unwrap();
        assert_eq!(id.len(), 20);
        assert!(id.bytes().all(|byte| byte.is_ascii_digit()));
        let stderr: Value =
            serde_json::from_reader(File::open(invocation.join("stderr.bin")).unwrap()).unwrap();
        assert_eq!(stderr["schemaVersion"], 1);
        assert_eq!(stderr["stage"], "process_spawn");
        assert_eq!(stderr["errorCategory"], error_category);
        assert_eq!(stderr["rawOsError"], errno);
    }
}
