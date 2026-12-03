use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use super::CandidateCommand as _;
use super::harness::assert_exit;
use super::workflow_run::{RunBundle, isolated_command};

fn read_environment(path: &Path) -> BTreeMap<String, String> {
    fs::read_to_string(path)
        .unwrap()
        .lines()
        .filter_map(|line| line.split_once('='))
        .map(|(name, value)| (name.to_owned(), value.to_owned()))
        .collect()
}

#[test]
fn local_step_strips_private_names_and_keeps_the_base_environment() {
    let bundle = RunBundle::new(
        r#"schemaVersion: 1
environmentPassthrough: []
steps:
  inspect:
    kind: cmd
    command: {argv: [sh, -ec, 'env > observed.env']}
"#,
    );
    let root = bundle.initial_cwd().to_str().unwrap();
    let path = std::env::var("PATH").unwrap();
    let base = [("PATH", path.as_str()), ("HOME", root), ("TMPDIR", root)];
    let private = [
        ("USEFUL_RUNNER_X", "runner-private"),
        ("SCHERZO_CONTINUATION_CONTEXT", "callers-context"),
        ("GIT_ASKPASS", "false"),
        ("GIT_ASKPASS_REQUIRE", "force"),
        ("GIT_TERMINAL_PROMPT", "0"),
        ("GIT_CURL_VERBOSE", "0"),
        ("GIT_CONFIG", "/dev/null"),
        ("GIT_CONFIG_COUNT", "1"),
        ("GIT_CONFIG_PARAMETERS", "'user.name'='fixture'"),
        ("GIT_CONFIG_GLOBAL", "/dev/null"),
        ("GIT_CONFIG_NOSYSTEM", "1"),
        ("GIT_CONFIG_SYSTEM", "/dev/null"),
        ("GIT_SSH", "false"),
        ("GIT_SSH_COMMAND", "false"),
        ("SSH_ASKPASS", "false"),
        ("SSH_ASKPASS_REQUIRE", "force"),
        ("SSH_AUTH_SOCK", "/fixture/agent.sock"),
        ("SSH_AGENT_PID", "9"),
        ("GITHUB_TOKEN", "fixture-token"),
        ("GIT_CONFIG_KEY_0", "user.name"),
        ("GIT_CONFIG_VALUE_0", "fixture"),
        ("GIT_TRACE_CURL", "0"),
    ];
    let output = isolated_command(&bundle.args(&bundle.result("reduced")))
        .envs(base)
        .envs(private)
        .candidate_output()
        .unwrap();
    assert_exit(&output, 0);

    let observed = read_environment(&bundle.execution_root().join("observed.env"));
    for (name, _) in private {
        assert!(!observed.contains_key(name), "{name} reached the step");
    }
    for (name, expected) in base {
        assert_eq!(
            observed.get(name).map(String::as_str),
            Some(expected),
            "{name}"
        );
    }
}

#[test]
fn continuation_replaces_the_callers_legacy_context_with_the_engine_context() {
    let bundle = RunBundle::new(
        r#"schemaVersion: 1
environmentPassthrough: [OBSERVATION_DIRECTORY]
steps:
  inspect:
    kind: cmd
    command:
      argv:
        - sh
        - -ec
        - |
          if test -f "$OBSERVATION_DIRECTORY/retry"; then
            env > "$OBSERVATION_DIRECTORY/continued.env"
          else
            env > "$OBSERVATION_DIRECTORY/initial.env"
            exit 75
          fi
"#,
    );
    let observations = bundle.initial_cwd().join("observations");
    fs::create_dir(&observations).unwrap();
    let destination = bundle.result("continuation");
    let legacy = "SCHERZO_CONTINUATION_CONTEXT";
    let current = "USEFUL_CONTINUATION_CONTEXT";
    let output = isolated_command(&bundle.args(&destination))
        .env("OBSERVATION_DIRECTORY", &observations)
        .env(legacy, "callers-context")
        .candidate_output()
        .unwrap();
    assert_exit(&output, 1);
    let initial = read_environment(&observations.join("initial.env"));
    assert!(!initial.contains_key(legacy));
    assert!(!initial.contains_key(current));

    fs::write(observations.join("retry"), b"").unwrap();
    let output = isolated_command(&[
        "workflow".to_owned(),
        "run".to_owned(),
        "retry".to_owned(),
        destination.to_str().unwrap().to_owned(),
        "--from".to_owned(),
        "inspect".to_owned(),
    ])
    .env("OBSERVATION_DIRECTORY", &observations)
    .env(legacy, "callers-context")
    .candidate_output()
    .unwrap();
    assert_exit(&output, 0);
    let continued = read_environment(&observations.join("continued.env"));
    let context = &continued[current];
    assert!(Path::new(context).is_file(), "{context}");
    assert_eq!(&continued[legacy], context);
}

#[test]
fn declared_provider_and_secret_names_reach_steps_and_narrowed_recovery_handlers() {
    // The retired token services are required as secrets under their variable names.
    let requirements = [
        ("integrations", "github", ["GH_TOKEN", "GH_TOKEN_FILE"]),
        (
            "integrations",
            "gitlab.com",
            ["GITLAB_TOKEN", "GITLAB_TOKEN_FILE"],
        ),
        (
            "integrations",
            "linear",
            [
                "USEFUL_LINEAR_ACCESS_TOKEN",
                "USEFUL_LINEAR_ACCESS_TOKEN_FILE",
            ],
        ),
        (
            "secrets",
            "MERGIFY_TOKEN",
            ["MERGIFY_TOKEN", "MERGIFY_TOKEN_FILE"],
        ),
        (
            "secrets",
            "BUILDKITE_API_TOKEN",
            ["BUILDKITE_API_TOKEN", "BUILDKITE_API_TOKEN_FILE"],
        ),
        (
            "secrets",
            "CLOUDFLARE_API_TOKEN",
            ["CLOUDFLARE_API_TOKEN", "CLOUDFLARE_API_TOKEN_FILE"],
        ),
    ];
    let provider_environment: BTreeMap<_, _> = requirements
        .iter()
        .flat_map(|(_, _, names)| names)
        .map(|&name| (name, format!("local-{name}")))
        .collect();
    for (kind, provider, required_names) in requirements {
        let bundle = RunBundle::new(&format!(
            r#"schemaVersion: 1
environmentPassthrough: [WORKFLOW_VISIBLE]
requires:
  {kind}:
    {provider}: {{}}
steps:
  inspect:
    kind: cmd
    command:
      argv: [sh, -ec, 'env > step.env; test -f handler.env || exit 75']
    recovery:
      retries: 1
      handler:
        kind: cmd
        environmentPassthrough: []
        command:
          argv:
            - sh
            - -ec
            - |
              env > handler.env
              printf '%s' '{{"schemaVersion":1,"decision":"recheck","summary":"Recorded handler environment.","reason":"Allow the target to recheck."}}' > "$USEFUL_RECOVERY_RESULT"
"#,
        ));
        let output = isolated_command(&bundle.args(&bundle.result("integrations")))
            .envs(&provider_environment)
            .env("WORKFLOW_VISIBLE", "declared")
            .candidate_output()
            .unwrap();
        assert_exit(&output, 0);

        for (file, workflow_visible) in [("step.env", Some("declared")), ("handler.env", None)] {
            let observed = read_environment(&bundle.execution_root().join(file));
            assert_eq!(
                observed.get("WORKFLOW_VISIBLE").map(String::as_str),
                workflow_visible,
                "{provider} in {file}"
            );
            for (&name, value) in &provider_environment {
                let expected = required_names.contains(&name).then_some(value);
                assert_eq!(observed.get(name), expected, "{provider} in {file}: {name}");
            }
        }
    }
}
