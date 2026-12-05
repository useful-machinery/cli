use std::cell::Cell;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use super::*;
use crate::workflow::admission::{
    CancellationPolicy, CancellationSource, EnvironmentSnapshot, ExecutionContext, ResolvedInput,
    ResolvedInputs, StepCredentialAnswer, StepCredentialOutcome, StepCredentialRequest,
    StepCredentialResolver, default_execution_policy_limits,
};
use crate::workflow::document::IntegrationProvider;
use crate::workflow::publication::FailureCodeV1;
use crate::workflow::step_workspace::StepWorkspaces;
use crate::workflow::test_support::AdmittedFixture;
use crate::workflow::wait::CredentialWaitReason;

struct RebuildFixture {
    _temporary: tempfile::TempDir,
    admitted: AdmittedWorkflow,
    run: PathBuf,
}

impl RebuildFixture {
    fn new(argv: &[&str]) -> Self {
        Self::with_credentials(argv, None)
    }

    fn with_credentials(argv: &[&str], resolver: Option<Arc<dyn StepCredentialResolver>>) -> Self {
        Self::with_view(argv, resolver, Vec::new())
    }

    fn with_view(
        argv: &[&str],
        resolver: Option<Arc<dyn StepCredentialResolver>>,
        hidden: Vec<crate::StepViewRoot>,
    ) -> Self {
        let temporary = tempfile::tempdir().unwrap();
        let run = temporary.path().join("run");
        let execution = temporary.path().join("execution");
        fs::create_dir(&run).unwrap();
        fs::create_dir(run.join(".private")).unwrap();
        fs::create_dir(&execution).unwrap();
        let argv = serde_json::to_string(argv).unwrap();
        let requires = if resolver.is_some() {
            "requires: {integrations: {github: {}}}"
        } else {
            ""
        };
        let source = format!(
            r#"schemaVersion: 1
{requires}
environmentPassthrough: [KEPT, ROOT_ONLY]
inputs:
  message: {{kind: text}}
steps:
  prepare:
    kind: cmd
    command: {{argv: [true-command]}}
    workspace:
      type: new
      rebuild:
        argv: {argv}
        inputs:
          message: {{ref: inputs.message}}
        environmentPassthrough: [KEPT]
        infrastructureExitCodes: [75]
"#,
        );
        let mut context = ExecutionContext::new(
            execution,
            default_execution_policy_limits(1),
            EnvironmentSnapshot::new([
                ("PATH", std::env::var_os("PATH").unwrap()),
                ("KEPT", "kept".into()),
                ("ROOT_ONLY", "hidden".into()),
            ]),
            CancellationPolicy::new(CancellationSource::new(), Duration::from_secs(1)),
        )
        .with_step_view_roots(hidden);
        if let Some(resolver) = resolver {
            context = context.with_step_credentials(resolver);
        }
        let admitted = AdmittedFixture::new(&temporary.path().join("source"), &source)
            .admit(
                ResolvedInputs::new(BTreeMap::from([(
                    "message".into(),
                    ResolvedInput::Text(Arc::from("bound text")),
                )])),
                context,
            )
            .with_step_workspaces(StepWorkspaces::new(
                Arc::new(fs::File::open(&run).unwrap().into()),
                run.clone(),
            ))
            .unwrap();
        Self {
            _temporary: temporary,
            admitted,
            run,
        }
    }

    fn workspace(&self) -> PathBuf {
        self.run.join("workspaces/prepare")
    }

    fn rebuild(&self, interrupted: impl Fn() -> bool) -> WorkspaceRebuildOutcome {
        let rebuild = &self.admitted.workflow().definition.workspace_rebuilds["prepare"];
        run_workspace_rebuild(
            &self.admitted,
            "prepare",
            rebuild,
            &BTreeMap::from([("message".to_owned(), InputValue::Text("bound text"))]),
            interrupted,
        )
    }

    fn rebuild_failure(&self) -> WorkspaceRebuildFailure {
        let WorkspaceRebuildOutcome::Failed(failure) = self.rebuild(|| false) else {
            panic!("expected a failed workspace rebuild");
        };
        *failure
    }
}

#[cfg(target_os = "linux")]
struct RebuildViewCredential(PathBuf);

#[cfg(target_os = "linux")]
impl StepCredentialResolver for RebuildViewCredential {
    fn resolve(&self, _request: StepCredentialRequest) -> io::Result<StepCredentialAnswer> {
        Ok(StepCredentialAnswer {
            outcomes: BTreeMap::from([(IntegrationProvider::Github, StepCredentialOutcome::Met)]),
            private_directories: vec![self.0.clone()],
            ..StepCredentialAnswer::default()
        })
    }
}

#[cfg(target_os = "linux")]
#[test]
fn a_rebuild_sees_only_the_private_directory_its_resolver_supplies() {
    let witness = tempfile::tempdir().unwrap();
    let hidden = witness.path().join("private");
    let selected = hidden.join("selected");
    fs::create_dir_all(&selected).unwrap();
    fs::create_dir(hidden.join("other")).unwrap();
    fs::write(selected.join("marker"), "selected").unwrap();
    let listing = witness.path().join("listing");

    for (resolver, exit) in [
        (None, "0"),
        (
            Some(Arc::new(RebuildViewCredential(selected)) as Arc<dyn StepCredentialResolver>),
            "42",
        ),
    ] {
        let fixture = RebuildFixture::with_view(
            &[
                "sh",
                "-ec",
                r#"ls -1A "$1" > "$2"
printf '%s' "$PWD" > rebuilt-in
if [ "$3" -ne 0 ]; then cat "$1/selected/marker" >> "$2"; fi
exit "$3""#,
                "rebuild",
                hidden.to_str().unwrap(),
                listing.to_str().unwrap(),
                exit,
            ],
            resolver,
            vec![crate::StepViewRoot::open(&hidden).unwrap()],
        );

        if exit == "0" {
            assert!(matches!(
                fixture.rebuild(|| false),
                WorkspaceRebuildOutcome::Rebuilt
            ));
            assert_eq!(fs::read_to_string(&listing).unwrap(), "");
            assert_eq!(
                fs::read_to_string(fixture.workspace().join("rebuilt-in")).unwrap(),
                fs::canonicalize(fixture.workspace())
                    .unwrap()
                    .to_str()
                    .unwrap()
            );
        } else {
            let failure = fixture.rebuild_failure();
            assert_eq!(failure.cause.code, FailureCodeV1::CommandExit);
            assert_eq!(failure.cause.exit_code, Some(42));
            assert_eq!(fs::read_to_string(&listing).unwrap(), "selected\nselected");
            assert!(!fixture.workspace().exists());
        }
    }
}

#[test]
fn a_successful_rebuild_replaces_the_old_workspace() {
    let fixture = RebuildFixture::new(&["sh", "-c", "printf restored > restored.txt"]);
    let workspace = fixture.workspace();
    fs::create_dir_all(&workspace).unwrap();
    fs::write(workspace.join("stale.txt"), "stale").unwrap();

    assert!(matches!(
        fixture.rebuild(|| false),
        WorkspaceRebuildOutcome::Rebuilt
    ));
    assert_eq!(
        fs::read_to_string(workspace.join("restored.txt")).unwrap(),
        "restored"
    );
    assert!(!workspace.join("stale.txt").exists());
}

#[test]
fn a_failed_rebuild_removes_only_its_workspace() {
    let fixture = RebuildFixture::new(&["sh", "-c", "printf partial > partial.txt; exit 1"]);
    let other_workspace = fixture.run.join("workspaces/other");
    fs::create_dir_all(&other_workspace).unwrap();

    let failure = fixture.rebuild_failure();
    assert_eq!(failure.cause.code, FailureCodeV1::CommandExit);
    assert_eq!(failure.cause.exit_code, Some(1));
    assert!(!fixture.workspace().exists());
    assert!(other_workspace.is_dir());
}

#[test]
fn a_missing_executable_is_a_failed_rebuild() {
    let fixture = RebuildFixture::new(&["useful-test-workspace-rebuild-missing-executable"]);
    let failure = fixture.rebuild_failure();
    assert_eq!(failure.cause.code, FailureCodeV1::ExecutableNotFound);
    assert!(!fixture.workspace().exists());
}

#[test]
fn a_spawn_error_preserves_the_operating_system_error() {
    let fixture = RebuildFixture::new(&["./missing-executable"]);
    let failure = fixture.rebuild_failure();
    assert_eq!(failure.cause.code, FailureCodeV1::CommandLaunchNotFound);
    assert_eq!(failure.diagnostic.unwrap().os_error, Some(libc::ENOENT));
    assert!(!fixture.workspace().exists());
}

#[test]
fn a_signal_is_a_command_exit_without_an_exit_code() {
    let fixture = RebuildFixture::new(&["sh", "-c", "kill -TERM \"$$\""]);
    let failure = fixture.rebuild_failure();
    assert_eq!(failure.cause.code, FailureCodeV1::CommandExit);
    assert_eq!(failure.cause.exit_code, None);
    assert!(failure.diagnostic.is_none());
    assert!(!fixture.workspace().exists());
}

#[test]
fn an_infrastructure_exit_removes_the_workspace_and_its_new_parent() {
    let fixture = RebuildFixture::new(&["sh", "-c", "printf partial > partial.txt; exit 75"]);

    assert!(matches!(
        fixture.rebuild(|| false),
        WorkspaceRebuildOutcome::Refused(WorkspaceRebuildRefusal::HostFailure { exit_code: 75 }),
    ));
    assert!(!fixture.workspace().exists());
    assert!(!fixture.run.join("workspaces").exists());
}

struct MissingGithubCredential;

impl StepCredentialResolver for MissingGithubCredential {
    fn resolve(&self, request: StepCredentialRequest) -> io::Result<StepCredentialAnswer> {
        assert_eq!(
            request.requirements[0].provider,
            IntegrationProvider::Github
        );
        Ok(StepCredentialAnswer {
            outcomes: BTreeMap::from([(
                IntegrationProvider::Github,
                StepCredentialOutcome::unmet(CredentialWaitReason::Missing),
            )]),
            ..StepCredentialAnswer::default()
        })
    }
}

#[test]
fn an_unmet_credential_refuses_the_rebuild_before_the_command_starts() {
    let fixture = RebuildFixture::with_credentials(
        &["sh", "-ec", "touch ../../rebuild-started"],
        Some(Arc::new(MissingGithubCredential)),
    );
    let outcome = fixture.rebuild(|| false);
    assert!(!fixture.run.join("rebuild-started").exists());
    assert!(!fixture.workspace().exists());
    assert!(matches!(
        outcome,
        WorkspaceRebuildOutcome::Refused(WorkspaceRebuildRefusal::CredentialUnmet {
            provider: IntegrationProvider::Github,
            reason: Some(CredentialWaitReason::Missing),
        }),
    ));
}

struct UnavailableGithubCredential;

impl StepCredentialResolver for UnavailableGithubCredential {
    fn resolve(&self, _request: StepCredentialRequest) -> io::Result<StepCredentialAnswer> {
        Ok(StepCredentialAnswer {
            outcomes: BTreeMap::from([(
                IntegrationProvider::Github,
                StepCredentialOutcome::Unavailable,
            )]),
            ..StepCredentialAnswer::default()
        })
    }
}

#[test]
fn an_unavailable_credential_fails_the_rebuild_before_the_command_starts() {
    let fixture = RebuildFixture::with_credentials(
        &["sh", "-ec", "touch ../../rebuild-started"],
        Some(Arc::new(UnavailableGithubCredential)),
    );
    let failure = fixture.rebuild_failure();
    assert!(!fixture.run.join("rebuild-started").exists());
    assert!(!fixture.workspace().exists());
    assert_eq!(failure.cause.code, FailureCodeV1::CredentialUnavailable);
    assert_eq!(
        serde_json::to_value(failure.diagnostic).unwrap(),
        serde_json::json!({"credentialProvider": "github", "credentialCause": "no_member"})
    );
}

#[test]
fn a_rebuild_sees_its_own_passthrough_and_bound_inputs() {
    let fixture = RebuildFixture::new(&[
        "sh",
        "-c",
        r#"printf '%s\n' "${KEPT-unset}" "${ROOT_ONLY-unset}" > environment
cat "$USEFUL_STEP_INPUTS/values/message" > message"#,
    ]);

    assert!(matches!(
        fixture.rebuild(|| false),
        WorkspaceRebuildOutcome::Rebuilt
    ));
    let workspace = fixture.workspace();
    assert_eq!(
        fs::read_to_string(workspace.join("environment")).unwrap(),
        "kept\nunset\n"
    );
    assert_eq!(
        fs::read_to_string(workspace.join("message")).unwrap(),
        "bound text"
    );
    assert_eq!(
        fs::read_dir(fixture.run.join(".private")).unwrap().count(),
        0
    );
}

#[test]
fn interrupting_a_rebuild_kills_its_process_group_and_removes_its_workspace() {
    let fixture = RebuildFixture::new(&[
        "sh",
        "-c",
        r#"(cd ../.. || exit 1
sleep 1
for check in 1 2 3; do
    if [ -f gate ]; then : > late; break; fi
    sleep 1
done) &
: > started
wait"#,
    ]);
    let workspace = fixture.workspace();
    let started = useful_support::monotonic_now();
    let command_started = Cell::new(false);
    let requested = || {
        command_started.set(workspace.join("started").exists());
        command_started.get() || useful_support::elapsed(started) >= Duration::from_secs(10)
    };

    assert!(matches!(
        fixture.rebuild(requested),
        WorkspaceRebuildOutcome::Interrupted
    ));
    assert!(command_started.get());
    assert!(!workspace.exists());
    fs::write(fixture.run.join("gate"), "").unwrap();
    useful_support::sleep(Duration::from_secs(4));
    assert!(!fixture.run.join("late").exists());
}
