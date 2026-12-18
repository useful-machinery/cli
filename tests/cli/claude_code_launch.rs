use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fs::{self, File};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use serde_json::{Value, json};

use crate::CandidateCommand as _;
use crate::claude_code_harness::{
    ClaudeCodeScript, ClaudeCodeStandIn, RESOURCE_BYTES, RecordedNativeSession,
};
use crate::harness::{RecordedLaunch, activity_observations, assert_exit, only_recorded_launch};
use crate::workflow_run::{
    RunBundle, response_claude_code_agent_source, result_claude_code_agent_source, result_json,
};

const DIAGNOSTICS: &str = "attempts/000001/diagnostics/claude-code-stream-json-v1";
const MODEL: &str = "fixture/claude";
const PROMPT: &str = "System instructions.\nSecond line.\n";
const MESSAGE: &str = "quoted \"hello\"\nnext line";
const PROMPT_LIMIT: usize = 1024 * 1024;
const FRAME_LIMIT: usize = 8 * 1024 * 1024;
const WARNING: &str = "warning ·";

fn bundle(source: &str) -> RunBundle {
    let bundle = RunBundle::new(source);
    bundle.write_source("system.md", PROMPT);
    bundle.write_source("message.md", MESSAGE);
    bundle
}

fn only_launch(claude: &ClaudeCodeStandIn) -> RecordedLaunch {
    only_recorded_launch(claude.launches())
}

fn only_directory(directory: &Path) -> PathBuf {
    let mut entries = fs::read_dir(directory).unwrap();
    let path = entries.next().unwrap().unwrap().path();
    assert!(path.is_dir());
    assert!(entries.next().is_none());
    path
}

fn session_id(launch: &RecordedLaunch) -> &str {
    let id = launch.arguments[9].to_str().unwrap();
    let groups = id.split('-').collect::<Vec<_>>();
    assert_eq!(
        groups.iter().map(|part| part.len()).collect::<Vec<_>>(),
        [8, 4, 4, 4, 12]
    );
    assert!(
        groups
            .iter()
            .all(|part| part.bytes().all(|byte| byte.is_ascii_hexdigit()))
    );
    id
}

fn mode(path: &Path) -> u32 {
    fs::metadata(path).unwrap().permissions().mode() & 0o777
}

fn recorded_mode(launch: &RecordedLaunch, name: &str) -> u32 {
    fs::read_to_string(launch.directory.join(format!("{name}.mode")))
        .unwrap()
        .parse()
        .unwrap()
}

fn assert_launch_arguments(launch: &RecordedLaunch, effort: &str, result: bool) {
    let prompt = Path::new(&launch.arguments[19]);
    assert!(prompt.is_absolute(), "{prompt:?}");
    let mut expected = vec![
        "-p",
        "--input-format",
        "stream-json",
        "--output-format",
        "stream-json",
        "--verbose",
        "--include-partial-messages",
        "--forward-subagent-text",
        "--session-id",
        session_id(launch),
        "--permission-mode",
        "auto",
        "--setting-sources",
        "user,project,local",
        "--model",
        MODEL,
        "--effort",
        effort,
        "--append-system-prompt-file",
        prompt.to_str().unwrap(),
    ];
    if result {
        let settings = Path::new(&launch.arguments[21]);
        let config = Path::new(&launch.arguments[25]);
        assert!(settings.is_absolute(), "{settings:?}");
        assert!(config.is_absolute(), "{config:?}");
        expected.extend([
            "--settings",
            settings.to_str().unwrap(),
            "--allowedTools",
            "mcp__useful_workflow_result__submit",
            "--mcp-config",
            config.to_str().unwrap(),
        ]);
    }
    assert_eq!(launch.arguments, expected);
    assert_eq!(
        fs::read(launch.directory.join("system-prompt")).unwrap(),
        PROMPT.as_bytes()
    );
    assert_eq!(recorded_mode(launch, "system-prompt"), 0o400);
}

#[test]
fn response_launch_forwards_exact_arguments_and_every_effort() {
    for effort in ["low", "medium", "high", "xhigh", "max"] {
        let claude = ClaudeCodeStandIn::new(&ClaudeCodeScript::response());
        let bundle = bundle(
            &response_claude_code_agent_source()
                .replace("effort: high", &format!("effort: {effort}")),
        );
        let destination = bundle.result("response");
        let output = claude
            .command(&bundle, &destination)
            .candidate_output()
            .unwrap();
        assert_exit(&output, 0);
        assert_eq!(result_json(&destination)["outcome"], "succeeded");
        assert_launch_arguments(&only_launch(&claude), effort, false);
    }
}

#[test]
fn result_launch_approves_only_the_result_tool_and_removes_its_configuration() {
    let claude = ClaudeCodeStandIn::new(&ClaudeCodeScript::response());
    let bundle = bundle(result_claude_code_agent_source());
    bundle.write_source(
        "result.schema.json",
        br#"{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"integer"}"#,
    );
    let destination = bundle.result("result");
    let output = claude
        .command(&bundle, &destination)
        .candidate_output()
        .unwrap();
    assert_exit(&output, 1);
    assert_eq!(
        result_json(&destination)["steps"][0]["detail"]["code"],
        "missing_result"
    );

    let launch = only_launch(&claude);
    assert_launch_arguments(&launch, "high", true);
    let recorded_config = launch.directory.join("mcp-config.json");
    assert_eq!(recorded_mode(&launch, "mcp-config.json"), 0o400);
    let config: Value = serde_json::from_reader(File::open(recorded_config).unwrap()).unwrap();
    let servers = config["mcpServers"].as_object().unwrap();
    assert_eq!(servers.len(), 1);
    let server = &servers["useful_workflow_result"];
    assert_eq!(server["type"], "stdio");
    assert_eq!(server["alwaysLoad"], true);
    let recorded_settings = launch.directory.join("settings.json");
    assert_eq!(recorded_mode(&launch, "settings.json"), 0o400);
    let settings: Value = serde_json::from_reader(File::open(recorded_settings).unwrap()).unwrap();
    let hooks = settings["hooks"].as_object().unwrap();
    assert_eq!(hooks.len(), 1);
    let stop = hooks["Stop"].as_array().unwrap();
    assert_eq!(stop.len(), 1);
    let commands = stop[0]["hooks"].as_array().unwrap();
    assert_eq!(commands.len(), 1);
    assert_eq!(commands[0]["type"], "command");
    assert_eq!(commands[0]["command"], server["command"]);
    assert_eq!(
        commands[0]["args"],
        json!([
            "--internal-claude-code-stop-check",
            server["env"]["USEFUL_INTERNAL_RESULT_TOOL_SOCKET"]
        ]),
    );
    assert!(!Path::new(&launch.arguments[21]).exists());
    assert!(!Path::new(&launch.arguments[25]).exists());
}

#[test]
fn launch_writes_one_user_frame_and_leaves_stdin_open() {
    let claude = ClaudeCodeStandIn::new(&ClaudeCodeScript::response());
    let bundle = bundle(response_claude_code_agent_source());
    let destination = bundle.result("stdin");
    let output = claude
        .command(&bundle, &destination)
        .candidate_output()
        .unwrap();
    assert_exit(&output, 0);

    let launch = only_launch(&claude);
    assert_eq!(
        fs::read(launch.directory.join("stdin.jsonl")).unwrap(),
        concat!(
            r#"{"message":{"content":[{"text":"quoted \"hello\"\nnext line","type":"text"}],"role":"user"},"type":"user"}"#,
            "\n"
        )
        .as_bytes(),
    );
    assert_eq!(
        fs::read_to_string(launch.directory.join("stdin-probe")).unwrap(),
        "open_empty"
    );
}

#[test]
fn launch_narrows_environment_and_uses_canonical_cwd_and_own_process_group() {
    let claude = ClaudeCodeStandIn::new(&ClaudeCodeScript::response());
    let source = response_claude_code_agent_source()
        .replace("schemaVersion: 1\n", "schemaVersion: 1\nenvironmentPassthrough: [FIXTURE_ALLOWED, CLAUDE_CODE_PROJECT_DIR_NAME, DISABLE_UPDATES]\n")
        .replace("    kind: agent\n", "    kind: agent\n    cwd: project\n");
    let bundle = bundle(&source);
    let cwd = bundle.execution_root().join("project");
    fs::create_dir(&cwd).unwrap();
    let destination = bundle.result("environment");
    let mut expected = BTreeMap::from([
        ("PATH", claude.path_directory().to_str().unwrap()),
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
    let output = claude
        .command(&bundle, &destination)
        .env_clear()
        .envs(expected.clone())
        .env("FIXTURE_UNDECLARED", "withheld")
        .env("USEFUL_FIXTURE_PRIVATE", "reserved")
        .env("CLAUDE_CODE_PROJECT_DIR_NAME", "unexpected-project")
        .env("DISABLE_UPDATES", "0")
        .candidate_output()
        .unwrap();
    assert_exit(&output, 0);
    expected.extend([
        ("USEFUL_RUN_ACTOR", "none"),
        ("DISABLE_UPDATES", "1"),
        ("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC", "1"),
        ("CLAUDE_CODE_DISABLE_OFFICIAL_MARKETPLACE_AUTOINSTALL", "1"),
        ("CLAUDE_CODE_DISABLE_AUTO_MEMORY", "1"),
        ("CLAUDE_CODE_DISABLE_GIT_INSTRUCTIONS", "1"),
        ("CLAUDE_CODE_EXIT_AFTER_STOP_DELAY", "5000"),
        ("CLAUDE_CODE_DISABLE_UNCHECKED_ACTIONS_ERROR", "1"),
    ]);
    let process = only_launch(&claude).process;
    assert_eq!(
        process.environment,
        expected
            .into_iter()
            .map(|(name, value)| (OsString::from(name), OsString::from(value)))
            .collect::<Vec<_>>()
    );
    assert_eq!(Path::new(&process.cwd), fs::canonicalize(cwd).unwrap());
    assert_eq!(process.process_group, i32::try_from(process.pid).unwrap());
    assert!(!bundle.initial_cwd().join(".claude").exists());
}

fn assert_native_session(launch: &RecordedLaunch, diagnostic_root: &Path) -> RecordedNativeSession {
    let record: RecordedNativeSession =
        serde_json::from_reader(File::open(launch.directory.join("native-session.json")).unwrap())
            .unwrap();
    let id = session_id(launch);
    assert_eq!(
        record.entries,
        BTreeSet::from([PathBuf::from(id), PathBuf::from(format!("{id}.jsonl"))])
    );
    let session = record.transcript.parent().unwrap();
    assert_eq!(session.parent().unwrap().parent().unwrap(), diagnostic_root);
    assert_eq!(session.file_name().unwrap(), "session");
    assert_eq!(record.transcript, session.join("transcript.jsonl"));
    assert_eq!(record.resources, session.join("resources"));
    assert!(!record.project.exists());
    let transcript: Value =
        serde_json::from_reader(File::open(&record.transcript).unwrap()).unwrap();
    assert_eq!(transcript["sessionId"], id);
    assert_eq!(
        fs::read(record.resources.join("resource.bin")).unwrap(),
        RESOURCE_BYTES
    );
    record
}

#[test]
fn native_session_links_retain_files_and_leave_unrelated_history() {
    for use_config in [true, false] {
        let claude = ClaudeCodeStandIn::new(&ClaudeCodeScript::response());
        let bundle = bundle(response_claude_code_agent_source());
        let config = if use_config {
            bundle.claude_config().to_path_buf()
        } else {
            bundle.initial_cwd().join(".claude")
        };
        let projects = config.join("projects");
        let unrelated = projects.join("unrelated");
        fs::create_dir_all(&unrelated).unwrap();
        fs::write(unrelated.join("keep.jsonl"), b"existing history").unwrap();
        let destination = bundle.result("session-bridge");
        let mut command = claude.command(&bundle, &destination);
        if !use_config {
            command.env_remove("CLAUDE_CONFIG_DIR");
        }
        let output = command.candidate_output().unwrap();
        assert_exit(&output, 0);
        let record = assert_native_session(
            &only_launch(&claude),
            &destination.join(DIAGNOSTICS).canonicalize().unwrap(),
        );
        assert_eq!(record.project.parent().unwrap(), projects);
        assert_eq!(fs::read_dir(&projects).unwrap().count(), 1);
        assert_eq!(
            fs::read(unrelated.join("keep.jsonl")).unwrap(),
            b"existing history"
        );
    }
}

#[test]
fn long_non_ascii_cwd_uses_the_native_project_slug() {
    let claude = ClaudeCodeStandIn::new(&ClaudeCodeScript::response());
    let bundle = bundle(response_claude_code_agent_source());
    let cwd = bundle
        .execution_root()
        .join("𐐀é".repeat(28))
        .join("x".repeat(156));
    fs::create_dir_all(&cwd).unwrap();
    let cwd = cwd.canonicalize().unwrap();
    assert!(cwd.to_str().unwrap().encode_utf16().count() > 200);
    let destination = bundle.result("long-cwd");
    let mut args = bundle.args(&destination);
    let execution_root = args
        .iter_mut()
        .skip_while(|arg| arg.as_str() != "--execution-root")
        .nth(1)
        .unwrap();
    *execution_root = cwd.to_str().unwrap().to_owned();
    let output = claude
        .command_with_args(&bundle, args, &[])
        .candidate_output()
        .unwrap();
    assert_exit(&output, 0);
    let launch = only_launch(&claude);
    assert_eq!(Path::new(&launch.process.cwd), cwd);
    assert_native_session(
        &launch,
        &destination.join(DIAGNOSTICS).canonicalize().unwrap(),
    );
    assert!(
        !activity_observations(&output.stderr, "diagnostic")
            .iter()
            .any(|payload| payload.starts_with(WARNING))
    );
    assert!(!bundle.claude_config().join("projects").exists());
}

#[test]
fn missing_native_transcript_warns_after_the_turn_without_failing_the_step() {
    let claude = ClaudeCodeStandIn::new(&ClaudeCodeScript {
        write_transcript: false,
        ..ClaudeCodeScript::response()
    });
    let bundle = bundle(response_claude_code_agent_source());
    let destination = bundle.result("missing-transcript");
    let output = claude
        .command(&bundle, &destination)
        .candidate_output()
        .unwrap();
    assert_exit(&output, 0);
    assert_eq!(result_json(&destination)["outcome"], "succeeded");
    let diagnostics = activity_observations(&output.stderr, "diagnostic");
    let warning = diagnostics
        .iter()
        .find(|payload| payload.starts_with(WARNING))
        .unwrap();
    let activity = std::str::from_utf8(&output.stderr).unwrap();
    assert!(
        activity.find("turn_completed").unwrap() < activity.find(warning).unwrap(),
        "{activity}"
    );
    let invocation = only_directory(&destination.join(DIAGNOSTICS));
    assert!(!invocation.join("session/transcript.jsonl").exists());
}

#[test]
fn attachments_follow_the_message_as_native_blocks_or_exact_staged_paths() {
    let claude = ClaudeCodeStandIn::new(&ClaudeCodeScript {
        capture_attachment_paths: true,
        ..ClaudeCodeScript::response()
    });
    let source = response_claude_code_agent_source()
        .replace("schemaVersion: 1\n", "schemaVersion: 1\ninputs:\n  evidence:\n    kind: attachments\n")
        .replace("          - file: message.md\n", "          - file: message.md\n        attachments:\n          - ref: inputs.evidence\n");
    let bundle = bundle(&source);
    // The quotes double the JSON size; raw attachment length would fit inline.
    let large = vec![b'"'; FRAME_LIMIT / 2];
    let attachments: [(&str, &str, &[u8]); 6] = [
        ("caller-text.txt", "text/plain", "snowman ☃".as_bytes()),
        ("caller-image.png", "image/png", b"\x89PNG\r\n\x1a\n"),
        ("caller-document.pdf", "application/pdf", b"%PDF-1.7\n"),
        ("caller-non-utf8.txt", "text/plain", b"non-utf8: \xff"),
        ("caller-binary.bin", "application/octet-stream", b"\x00\xff"),
        ("caller-large.txt", "text/plain", &large),
    ];
    let mut options = Vec::new();
    for (name, media_type, bytes) in attachments {
        let path = bundle.initial_cwd().join(name);
        fs::write(&path, bytes).unwrap();
        options.extend([
            "--input-attachment".to_owned(),
            "evidence".to_owned(),
            media_type.to_owned(),
            path.to_str().unwrap().to_owned(),
        ]);
    }
    let destination = bundle.result("attachments");
    let output = claude
        .command_with_args(&bundle, bundle.args(&destination), &options)
        .candidate_output()
        .unwrap();
    assert_exit(&output, 0);
    let launch = only_launch(&claude);
    let wire = fs::read_to_string(launch.directory.join("stdin.jsonl")).unwrap();
    assert!(wire.ends_with('\n'));
    assert!(wire.len() <= FRAME_LIMIT);
    for (name, _, _) in attachments {
        assert!(!wire.contains(name));
    }
    let frame: Value = serde_json::from_str(&wire).unwrap();
    let received = frame["message"]["content"].as_array().unwrap();
    assert_eq!(received.len(), attachments.len() + 1);
    let mut expected = vec![
        json!({"type":"text","text": MESSAGE}),
        json!({"type":"text","text": "Scherzo attachment 000000 (text/plain) follows:\nsnowman ☃"}),
        json!({"type":"image","source":{"type":"base64","media_type":"image/png","data":"iVBORw0KGgo="}}),
        json!({"type":"document","source":{"type":"base64","media_type":"application/pdf","data":"JVBERi0xLjcK"}}),
    ];
    for (index, (_, media_type, bytes)) in attachments.iter().enumerate().skip(3) {
        let identity = format!("{index:06}");
        let path = received[index + 1]["text"]
            .as_str()
            .unwrap()
            .strip_prefix(&format!("Scherzo attachment {identity} has media type {media_type} and is available to runner tools at "))
            .unwrap()
            .strip_suffix('.')
            .unwrap();
        assert!(Path::new(path).is_absolute());
        assert!(Path::new(path).ends_with(Path::new("attachments").join(&identity)));
        assert_eq!(
            fs::read(launch.directory.join(format!("attachment-{identity}"))).unwrap(),
            *bytes
        );
        expected.push(json!({"type": "text", "text": format!("Scherzo attachment {identity} has media type {media_type} and is available to runner tools at {path}.")}));
    }
    let expected = json!({"type":"user","message":{"role":"user","content":expected}});
    assert_eq!(wire, format!("{expected}\n"));
}

#[test]
fn oversized_system_prompt_fails_with_structured_diagnostic_before_launch() {
    let claude = ClaudeCodeStandIn::new(&ClaudeCodeScript::response());
    let bundle = bundle(response_claude_code_agent_source());
    bundle.write_source("system.md", "s".repeat(PROMPT_LIMIT + 1));
    let destination = bundle.result("large-prompt");
    let output = claude
        .command(&bundle, &destination)
        .candidate_output()
        .unwrap();
    assert_exit(&output, 1);
    assert!(claude.launches().is_empty());
    let result = result_json(&destination);
    let step = &result["steps"][0];
    assert_eq!(step["detail"]["code"], "harness_input_too_large");
    assert_eq!(
        step["diagnostic"],
        json!({
            "harnessInput": "system_prompt",
            "limitBytes": PROMPT_LIMIT,
            "observedBytes": PROMPT_LIMIT + 1,
        })
    );
}

#[test]
fn two_steps_get_distinct_invocations_with_private_native_sessions() {
    let claude = ClaudeCodeStandIn::new(&ClaudeCodeScript::response());
    let source = response_claude_code_agent_source().replace(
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
    let bundle = bundle(&source);
    let destination = bundle.result("fresh-sessions");
    let output = claude
        .command(&bundle, &destination)
        .candidate_output()
        .unwrap();
    assert_exit(&output, 0);
    let diagnostic_root = destination.join(DIAGNOSTICS).canonicalize().unwrap();
    let [first, second] = claude.launches().try_into().unwrap();
    assert_ne!(session_id(&first), session_id(&second));
    let diagnostic_paths: BTreeSet<_> = fs::read_dir(&diagnostic_root)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    assert_eq!(diagnostic_paths.len(), 2);
    let terminal: Value = serde_json::from_slice(&output.stdout).unwrap();
    let terminal_steps = terminal["result"]["steps"].as_array().unwrap();

    let mut recorded_paths = BTreeSet::new();
    let mut steps = BTreeSet::new();
    for launch in [first, second] {
        let record = assert_native_session(&launch, &diagnostic_root);
        let session = record.transcript.parent().unwrap();
        assert_eq!(mode(session), 0o700);
        assert_eq!(mode(&record.resources), 0o700);
        let invocation = session.parent().unwrap();
        let metadata: Value =
            serde_json::from_reader(File::open(invocation.join("metadata.json")).unwrap()).unwrap();
        assert_eq!(metadata["profile"], "ClaudeCodeStreamJsonV1");
        assert_eq!(metadata["claudeCodeVersion"], "2.1.321");
        assert_eq!(
            metadata["nativeSession"],
            json!({"relativeDirectory":"session","formatVersion":1})
        );
        let step = terminal_steps
            .iter()
            .find(|step| step["id"] == metadata["stepId"])
            .unwrap();
        assert_eq!(
            metadata["invocationId"],
            step["invocations"][0]["invocationId"]
        );
        recorded_paths.insert(invocation.to_path_buf());
        steps.insert(metadata["stepId"].as_str().unwrap().to_owned());
    }
    assert_eq!(recorded_paths, diagnostic_paths);
    assert_eq!(steps, BTreeSet::from(["answer".into(), "second".into()]));
}

#[test]
fn revoked_and_removed_executables_retain_spawn_diagnostics() {
    for (hook, errno) in [
        (r#"chmod 0600 "$0""#, libc::EACCES),
        (r#"rm "$0""#, libc::ENOENT),
    ] {
        let claude = ClaudeCodeStandIn::with_capability_hook(&ClaudeCodeScript::response(), hook);
        let bundle = bundle(response_claude_code_agent_source());
        let destination = bundle.result("spawn-failure");
        let output = claude
            .command(&bundle, &destination)
            .candidate_output()
            .unwrap();
        assert_exit(&output, 1);
        assert!(claude.launches().is_empty());
        let result = result_json(&destination);
        let step = &result["steps"][0];
        assert_eq!(step["detail"]["code"], "harness_start_failed");
        assert!(step.get("diagnostic").is_none(), "{step}");
        let invocation = only_directory(&destination.join("attempts/000001/invocations"));
        let stderr = fs::read_to_string(invocation.join("stderr.bin")).unwrap();
        assert_eq!(stderr.lines().count(), 1, "{stderr:?}");
        assert!(stderr.starts_with("claude process release: "), "{stderr:?}");
        assert!(
            stderr.ends_with(&format!(" (os error {errno})\n")),
            "{stderr:?}"
        );
    }
}
