use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::process::Output;

use serde_json::{Value, json};

use crate::CandidateCommand as _;
use crate::codex_harness::{
    CodexScript, CodexStandIn, VERSION, client_frames, lead_thread_id, sqlite_home,
};
use crate::harness::{RecordedLaunch, assert_exit, only_recorded_launch};
use crate::workflow_run::{
    RunBundle, response_codex_agent_source, result_codex_agent_source, result_json, succeeded,
};

const MODEL: &str = "fixture/codex";
const NATIVE: &str = "native fixture instructions";
const SYSTEM: &str = "System instructions.\nSecond line.\n";
const MESSAGE: &str = "quoted \"hello\"\nnext line";
const MIB: usize = 1024 * 1024;
const DIAGNOSTICS: &str = "attempts/000001/diagnostics/codex-app-server-v1";
const PROBES: &[u8] = b"--version\napp-server generate-json-schema --out ../schemas\n";

fn bundle(source: &str, system_prompt: &str) -> RunBundle {
    let bundle = RunBundle::new(source);
    bundle.write_source("system.md", system_prompt);
    bundle.write_source("message.md", MESSAGE);
    bundle
}

fn create_codex_home(bundle: &RunBundle) -> PathBuf {
    let home = bundle.initial_cwd().join(".codex");
    fs::create_dir(&home).unwrap();
    home
}

fn run(codex: &CodexStandIn, bundle: &RunBundle, destination: &Path) -> Output {
    codex
        .command(bundle, destination)
        .candidate_output()
        .unwrap()
}

fn successful_launch(codex: &CodexStandIn, bundle: &RunBundle) -> RecordedLaunch {
    create_codex_home(bundle);
    succeeded(&run(codex, bundle, &bundle.result("run")));
    only_recorded_launch(codex.launches())
}

#[test]
fn app_server_arguments_pin_project_trust_and_keep_sqlite_outside_native_home() {
    let codex = CodexStandIn::new(&CodexScript::response());
    let cwd_name = "project \"quoted\"";
    let cwd_yaml = serde_json::to_string(cwd_name).unwrap();
    let source = response_codex_agent_source().replace(
        "    kind: agent\n",
        &format!("    kind: agent\n    cwd: {cwd_yaml}\n"),
    );
    let bundle = bundle(&source, SYSTEM);
    let cwd = bundle.execution_root().join(cwd_name);
    fs::create_dir(&cwd).unwrap();
    let codex_home = bundle.initial_cwd().join("native home");
    fs::create_dir(&codex_home).unwrap();
    fs::write(codex_home.join("config.toml"), "# native settings\n").unwrap();

    let destination = bundle.result("arguments");
    let output = codex
        .command(&bundle, &destination)
        .env("CODEX_HOME", &codex_home)
        .candidate_output()
        .unwrap();
    succeeded(&output);

    let launch = only_recorded_launch(codex.launches());
    let cwd = fs::canonicalize(cwd).unwrap();
    assert_eq!(Path::new(&launch.process.cwd), cwd);
    let dir = sqlite_home(&launch);
    let project = format!(
        "projects={{{}={{trust_level=\"trusted\"}}}}",
        serde_json::to_string(&cwd).unwrap()
    );
    let sqlite = format!("sqlite_home={}", serde_json::to_string(&dir).unwrap());
    assert_eq!(
        launch.arguments,
        [
            "--dangerously-bypass-hook-trust",
            "-c",
            &project,
            "-c",
            &sqlite,
            "app-server",
            "--strict-config",
            "--listen",
            "stdio://",
        ]
        .map(OsString::from)
    );
    assert!(dir.is_absolute());
    assert!(!dir.starts_with(cwd));
    assert!(!dir.starts_with(fs::canonicalize(&codex_home).unwrap()));
    let mode = fs::read_to_string(launch.directory.join("sqlite-mode")).unwrap();
    assert_eq!(mode.parse::<u32>().unwrap(), 0o700);
    assert!(!dir.exists());
    let native_files: Vec<_> = fs::read_dir(&codex_home)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    assert_eq!(native_files, [OsString::from("config.toml")]);
    assert_eq!(
        fs::read(codex_home.join("config.toml")).unwrap(),
        b"# native settings\n"
    );
}

#[test]
fn launches_with_only_base_and_declared_environment_in_a_fresh_process_group() {
    let codex = CodexStandIn::new(&CodexScript::response());
    let source = response_codex_agent_source().replace(
        "schemaVersion: 1\n",
        "schemaVersion: 1\nenvironmentPassthrough: [FIXTURE_ALLOWED, CODEX_HOME]\n",
    );
    let bundle = bundle(&source, SYSTEM);
    let codex_home = create_codex_home(&bundle);
    let destination = bundle.result("environment");
    let mut expected = BTreeMap::from([
        ("PATH", codex.path_directory().to_str().unwrap()),
        ("HOME", bundle.initial_cwd().to_str().unwrap()),
        ("USER", "fixture-user"),
        ("LOGNAME", "fixture-login"),
        ("LANG", "C"),
        ("LC_ALL", "C"),
        ("LC_CTYPE", "C"),
        ("TERM", "dumb"),
        ("TMPDIR", bundle.initial_cwd().to_str().unwrap()),
        ("FIXTURE_ALLOWED", "declared"),
        ("CODEX_HOME", codex_home.to_str().unwrap()),
    ]);
    let output = codex
        .command(&bundle, &destination)
        .env_clear()
        .envs(expected.clone())
        .env("FIXTURE_UNDECLARED", "withheld")
        .env("USEFUL_FIXTURE_PRIVATE", "reserved")
        .candidate_output()
        .unwrap();
    succeeded(&output);
    expected.insert("USEFUL_RUN_ACTOR", "none");
    let process = only_recorded_launch(codex.launches()).process;
    assert_eq!(
        process.environment,
        expected
            .into_iter()
            .map(|(name, value)| (OsString::from(name), OsString::from(value)))
            .collect::<Vec<_>>()
    );
    assert_eq!(process.process_group, i32::try_from(process.pid).unwrap());
}

#[test]
fn falls_back_to_dot_codex_under_home() {
    let codex = CodexStandIn::new(&CodexScript::response());
    let bundle = bundle(response_codex_agent_source(), SYSTEM);
    let launch = successful_launch(&codex, &bundle);
    assert_eq!(
        PathBuf::from(fs::read_to_string(launch.directory.join("codex-home")).unwrap()),
        bundle.initial_cwd().join(".codex")
    );
    assert!(
        !launch
            .process
            .environment
            .iter()
            .any(|(name, _)| name == "CODEX_HOME")
    );
}

#[test]
fn refuses_relative_missing_or_staging_ancestor_codex_home_before_launch() {
    for case in [
        "relative",
        "missing",
        "missing-fallback",
        "encloses-staging",
    ] {
        let codex = CodexStandIn::new(&CodexScript::response());
        let bundle = bundle(response_codex_agent_source(), SYSTEM);
        let destination = bundle.result(case);
        let mut command = codex.command(&bundle, &destination);
        match case {
            "relative" => {
                let relative = "relative-codex-home";
                fs::create_dir(bundle.initial_cwd().join(relative)).unwrap();
                command
                    .current_dir(bundle.initial_cwd())
                    .env("CODEX_HOME", relative)
            }
            "missing" => command.env("CODEX_HOME", bundle.initial_cwd().join("missing")),
            "encloses-staging" => command.env(
                "CODEX_HOME",
                fs::canonicalize(bundle.initial_cwd()).unwrap(),
            ),
            _ => command.env_remove("CODEX_HOME"),
        };
        let output = command.candidate_output().unwrap();
        assert_exit(&output, 1);
        assert_eq!(codex.recorded_probes(), PROBES, "{case}");
        assert!(codex.launches().is_empty(), "{case}");
        let terminal: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(terminal["outcome"], "failed", "{case}: {terminal}");
        assert_eq!(
            result_json(&destination)["steps"][0]["detail"],
            json!({"phase": "start", "code": "harness_start_failed"}),
            "{case}"
        );
    }
}

#[test]
fn response_and_result_send_exact_native_frames_then_end_input() {
    for (source, result_mode, effort) in [
        (response_codex_agent_source(), false, "xhigh"),
        (result_codex_agent_source(), true, "high"),
    ] {
        let script = CodexScript {
            final_message: if result_mode {
                r#"{"result":"7"}"#.to_owned()
            } else {
                CodexScript::response().final_message
            },
            ..CodexScript::response()
        };
        let codex = CodexStandIn::new(&script);
        let bundle = bundle(source, SYSTEM);
        if result_mode {
            bundle.write_source(
                "result.schema.json",
                r#"{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"integer","minimum":1}"#,
            );
        }

        let launch = successful_launch(&codex, &bundle);
        let mut frames = client_frames(&launch);
        assert_eq!(frames.len(), 5);
        for (position, frame) in frames.iter_mut().enumerate() {
            let frame = frame.as_object_mut().unwrap();
            if position != 1 {
                assert!(frame.remove("id").unwrap().is_number());
            }
            assert!(!frame.contains_key("jsonrpc"));
        }
        let cwd = fs::canonicalize(bundle.execution_root()).unwrap();
        let mut expected_turn = json!({
            "method": "turn/start",
            "params": {
                "threadId": lead_thread_id(launch.process.pid),
                "input": [{"type": "text", "text": MESSAGE}],
                "cwd": cwd,
                "model": MODEL,
                "effort": effort,
            }
        });
        if result_mode {
            let result = frames[4]["params"]["outputSchema"]["properties"]["result"]
                .as_object_mut()
                .unwrap();
            // The provider hint can change without changing the result schema.
            result.remove("description");
            expected_turn["params"]["outputSchema"] = json!({
                "type": "object",
                "properties": {"result": {"type": "string"}},
                "required": ["result"],
                "additionalProperties": false,
            });
        }
        assert_eq!(
            frames,
            [
                json!({"method": "initialize", "params": {"clientInfo": {"name": "useful", "version": crate::version()}}}),
                json!({"method": "initialized", "params": {}}),
                json!({"method": "config/read", "params": {"cwd": cwd, "includeLayers": true}}),
                json!({"method": "thread/start", "params": {
                    "model": MODEL,
                    "cwd": cwd,
                    "approvalPolicy": "on-request",
                    "approvalsReviewer": "auto_review",
                    "sandbox": "workspace-write",
                    "developerInstructions": format!("{NATIVE}\n\n{SYSTEM}"),
                    "ephemeral": true,
                    "config": {"bypass_hook_trust": true},
                }}),
                expected_turn,
            ]
        );
        assert!(launch.directory.join("client-eof").is_file());
    }
}

#[test]
fn either_source_of_developer_instructions_can_stand_alone() {
    for (native, system, expected) in [
        (Some(NATIVE), "", NATIVE),
        (Some(""), SYSTEM, SYSTEM),
        (None, SYSTEM, SYSTEM),
    ] {
        let codex = CodexStandIn::new(&CodexScript {
            developer_instructions: native.map(str::to_owned),
            model_provider: None,
            ..CodexScript::response()
        });
        let bundle = bundle(response_codex_agent_source(), system);
        let launch = successful_launch(&codex, &bundle);

        let frames = client_frames(&launch);
        assert_eq!(frames[3]["params"]["developerInstructions"], expected);
        assert!(frames[3]["params"].get("modelProvider").is_none());
    }
}

#[test]
fn model_and_effort_arrive_verbatim() {
    for effort in ["low", "xhigh", "future-native-effort", " "] {
        let model = "other provider/model";
        let source = response_codex_agent_source()
            .replace(MODEL, model)
            .replace("effort: xhigh", &format!("effort: \"{effort}\""));
        let codex = CodexStandIn::new(&CodexScript::response());
        let bundle = bundle(&source, SYSTEM);
        let launch = successful_launch(&codex, &bundle);
        let frames = client_frames(&launch);
        assert_eq!(frames[3]["params"]["model"], model);
        assert_eq!(frames[4]["params"]["model"], model);
        assert_eq!(frames[4]["params"]["effort"], effort);
    }
}

#[test]
fn malformed_codex_profiles_are_refused_before_any_launch() {
    let profile = "        model: fixture/codex\n        effort: xhigh\n";
    for invalid in [
        "        effort: xhigh\n",
        "        model: fixture/codex\n",
        "        model: \"\"\n        effort: xhigh\n",
        "        model: fixture/codex\n        effort: \"\"\n",
        "        model: fixture/codex\n        effort: xhigh\n        modelProvider: fixture\n",
        "        model: fixture/codex\n        effort: xhigh\n        apiKey: fixture\n",
    ] {
        let codex = CodexStandIn::new(&CodexScript::response());
        let source = response_codex_agent_source().replace(profile, invalid);
        let bundle = bundle(&source, SYSTEM);
        let destination = bundle.result("invalid-profile");
        let output = run(&codex, &bundle, &destination);
        assert_exit(&output, 1);
        let rejection: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(rejection["outcome"], "rejected", "{rejection}");
        assert_eq!(rejection["phase"], "resolution", "{rejection}");
        assert_eq!(
            rejection["diagnostics"][0]["code"], "invalid_workflow_structure",
            "{rejection}"
        );
        assert!(!destination.exists());
        assert!(codex.recorded_probes().is_empty());
        assert!(codex.launches().is_empty());
    }
}

fn attachment_bundle() -> RunBundle {
    let source = response_codex_agent_source()
        .replace("schemaVersion: 1\n", "schemaVersion: 1\ninputs:\n  evidence:\n    kind: attachments\n")
        .replace("          - file: message.md\n", "          - file: message.md\n        attachments:\n          - ref: inputs.evidence\n");
    bundle(&source, SYSTEM)
}

fn launch_with_attachments(
    codex: &CodexStandIn,
    attachments: &[(&str, &str, &[u8])],
) -> RecordedLaunch {
    let bundle = attachment_bundle();
    create_codex_home(&bundle);
    let mut options = Vec::new();
    for (name, media_type, bytes) in attachments {
        let path = bundle.initial_cwd().join(name);
        fs::write(&path, bytes).unwrap();
        options.extend([
            "--input-attachment".to_owned(),
            "evidence".to_owned(),
            (*media_type).to_owned(),
            path.to_str().unwrap().to_owned(),
        ]);
    }
    let destination = bundle.result("attachments");
    let output = codex
        .command_with_options(&bundle, &destination, &options)
        .candidate_output()
        .unwrap();
    succeeded(&output);
    only_recorded_launch(codex.launches())
}

#[test]
fn attachments_follow_the_message_as_text_images_and_staged_references() {
    let attachments: [(&str, &str, &[u8]); 7] = [
        ("caller-text.txt", "text/plain", "snowman ☃".as_bytes()),
        ("caller-json.json", "application/json", br#"{"value":7}"#),
        ("caller-image.png", "image/png", b"\x89PNG\r\n\x1a\n"),
        ("caller-image.jpeg", "image/jpeg", b"\xff\xd8\xff\xd9"),
        ("caller-document.pdf", "application/pdf", b"%PDF-1.7\n"),
        ("caller-non-utf8.txt", "text/plain", b"non-utf8: \xff"),
        ("caller-binary.bin", "application/octet-stream", b"\x00\xff"),
    ];
    let codex = CodexStandIn::new(&CodexScript::response());
    let launch = launch_with_attachments(&codex, &attachments);
    let sqlite = sqlite_home(&launch);
    let frames = client_frames(&launch);
    let received = frames[4]["params"]["input"].as_array().unwrap();
    assert_eq!(received.len(), attachments.len() + 1);
    assert_eq!(received[0], json!({"type": "text", "text": MESSAGE}));

    let wire = frames[4].to_string();
    for (index, (name, media_type, bytes)) in attachments.into_iter().enumerate() {
        let actual = &received[index + 1];
        assert!(!wire.contains(name));
        let identity = format!("{index:06}");
        let expected = match index {
            0 | 1 => {
                let text = std::str::from_utf8(bytes).unwrap();
                json!({"type": "text", "text": format!("Scherzo attachment {identity} ({media_type}) follows:\n{text}")})
            }
            2 | 3 => {
                let path = actual["path"].as_str().unwrap();
                assert_staged_path(path, &identity);
                let invocation_staging = Path::new(path).ancestors().nth(2).unwrap();
                assert!(
                    sqlite.parent().unwrap().starts_with(invocation_staging),
                    "SQLite directory {sqlite:?} is outside invocation staging {invocation_staging:?}"
                );
                let image = launch.directory.join(format!("local-image-{}", index + 1));
                assert_eq!(fs::read(image).unwrap(), bytes);
                json!({"type": "localImage", "path": path})
            }
            _ => {
                let prefix = format!(
                    "Scherzo attachment {identity} has media type {media_type} and is available to runner tools at "
                );
                let path = actual["text"]
                    .as_str()
                    .unwrap()
                    .strip_prefix(&prefix)
                    .unwrap()
                    .strip_suffix('.')
                    .unwrap();
                assert_staged_path(path, &identity);
                json!({"type": "text", "text": format!("{prefix}{path}.")})
            }
        };
        assert_eq!(*actual, expected);
    }
}

fn assert_staged_path(path: &str, identity: &str) {
    let path = Path::new(path);
    assert!(path.is_absolute(), "{path:?}");
    assert!(
        path.ends_with(Path::new("attachments").join(identity)),
        "{path:?}"
    );
}

#[test]
fn a_sixteen_mib_text_attachment_arrives_whole_in_the_first_turn() {
    let attachment = "x".repeat(16 * MIB);
    let codex = CodexStandIn::new(&CodexScript::response());
    let launch = launch_with_attachments(
        &codex,
        &[("large.txt", "text/plain", attachment.as_bytes())],
    );
    let frames = client_frames(&launch);
    assert_eq!(frames[4]["method"], "turn/start");
    let input = frames[4]["params"]["input"].as_array().unwrap();
    assert_eq!(input.len(), 2);
    assert_eq!(input[0], json!({"type": "text", "text": MESSAGE}));
    let text = input[1]["text"].as_str().unwrap();
    assert_eq!(input[1]["type"], "text");
    let received = text
        .strip_prefix("Scherzo attachment 000000 (text/plain) follows:\n")
        .unwrap();
    assert_eq!(received.len(), attachment.len());
    assert!(received == attachment, "attachment contents changed");
}

#[test]
fn oversized_system_prompt_fails_before_the_app_server_launch() {
    let codex = CodexStandIn::new(&CodexScript::response());
    let bundle = bundle(response_codex_agent_source(), &"p".repeat(MIB + 1));
    create_codex_home(&bundle);
    let destination = bundle.result("prompt-limit");
    let output = run(&codex, &bundle, &destination);
    assert_exit(&output, 1);
    assert_eq!(codex.recorded_probes(), PROBES);
    assert!(codex.launches().is_empty());
    let result = result_json(&destination);
    assert_eq!(
        result["steps"][0]["detail"]["code"],
        "harness_input_too_large"
    );
}

#[test]
fn two_codex_steps_leave_distinct_diagnostics_with_conversation_records() {
    let codex = CodexStandIn::new(&CodexScript::response());
    let source = response_codex_agent_source().replace(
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
    let bundle = bundle(&source, SYSTEM);
    create_codex_home(&bundle);
    let destination = bundle.result("diagnostics");
    succeeded(&run(&codex, &bundle, &destination));
    assert_eq!(codex.launches().len(), 2);

    let mut steps = BTreeSet::new();
    let mut invocations = BTreeSet::new();
    for entry in fs::read_dir(destination.join(DIAGNOSTICS)).unwrap() {
        let path = entry.unwrap().path();
        assert!(path.is_dir());
        let name = path.file_name().unwrap().to_str().unwrap();
        let ulid = name.strip_prefix("invocation-").unwrap();
        assert_eq!(ulid.len(), 26);
        assert!(
            ulid.bytes()
                .all(|ch| b"0123456789abcdefghjkmnpqrstvwxyz".contains(&ch))
        );
        assert!(invocations.insert(ulid.to_owned()));

        let metadata: Value =
            serde_json::from_reader(File::open(path.join("metadata.json")).unwrap()).unwrap();
        assert_eq!(metadata["profile"], "CodexAppServerV1");
        assert_eq!(metadata["codexVersion"], VERSION);
        assert_eq!(
            metadata["conversationRecord"],
            json!({"relativeDirectory": "session", "formatVersion": 1}),
        );
        assert!(path.join("session/conversations.json").is_file());
        steps.insert(metadata["stepId"].as_str().unwrap().to_owned());
    }
    assert_eq!(invocations.len(), 2);
    assert_eq!(
        steps,
        BTreeSet::from(["answer".to_owned(), "second".to_owned()])
    );
}

#[test]
fn qualified_codex_version_off_the_anchor_runs_successfully() {
    let codex = CodexStandIn::new(&CodexScript {
        version: "0.147.23".to_owned(),
        ..CodexScript::response()
    });
    let bundle = bundle(response_codex_agent_source(), SYSTEM);
    successful_launch(&codex, &bundle);
    let invocations: Vec<_> = fs::read_dir(bundle.result("run").join(DIAGNOSTICS))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    let [invocation] = invocations.as_slice() else {
        panic!("expected one invocation: {invocations:?}")
    };
    let metadata: Value =
        serde_json::from_reader(File::open(invocation.join("metadata.json")).unwrap()).unwrap();
    assert_eq!(metadata["codexVersion"], "0.147.23");
}
