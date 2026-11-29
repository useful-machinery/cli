use std::ffi::{OsStr, OsString};
use std::fs;
use std::path::PathBuf;
use std::time::Duration;

use useful_execution::EnvironmentSnapshot;

use super::*;
use crate::agent_login::cloud::{CloudFailure, GrantTokenFailure, GrantTokenRefusal};
use crate::agent_login::codex;
use crate::agent_login::directory;
use crate::agent_login::grant_token::tests::{ASSIGNMENT, CONNECTION_AUTHORIZATION_ID, Fixture};
use crate::agent_login::offer_with_grant_tokens;
use crate::agent_login::readiness::readiness_path;
use crate::control_protocol::{AgentLoginProvider, CredentialMode};
use crate::service::FAKE_GRANT_ID;
use crate::service::{
    FAKE_GRANT_TOKEN_SENTINEL, FakeGrantToken, controlled_sleeper, fake_grant_token, with_watchdog,
};

const GITHUB: AgentLoginProvider = AgentLoginProvider::Github;
const WORKFLOW: &str = "workflow.yaml";
const NEEDS_ATTENTION: FakeGrantToken = FakeGrantToken::Fail(GrantTokenFailure::Refused(
    GrantTokenRefusal::NeedsAttention,
));
const NO_ANSWER: FakeGrantToken =
    FakeGrantToken::Fail(GrantTokenFailure::Cloud(CloudFailure::Transport));

fn request(
    step: &str,
    provider: IntegrationProvider,
    side: IntegrationAs,
) -> StepCredentialRequest {
    StepCredentialRequest {
        workflow_path: WORKFLOW.to_owned(),
        step: step.to_owned(),
        requirements: vec![(provider, side)],
    }
}

fn token_file(environment: &StepCredentialEnvironment, generation: u64) -> PathBuf {
    let token = fake_grant_token(GITHUB, generation);
    assert_eq!(environment[OsStr::new("GH_TOKEN")], OsStr::new(&token));
    let file = PathBuf::from(&environment[OsStr::new("GH_TOKEN_FILE")]);
    assert_eq!(fs::read(&file).unwrap(), token.as_bytes());
    file
}

fn list_github(fixture: &Fixture) {
    fixture.list(&["github"]);
}

fn installation(fixture: &Fixture, generation: u64) {
    fixture.cloud.answer_grant_token_at(
        GITHUB,
        IntegrationAs::Org,
        FakeGrantToken::IssueFrom(CONNECTION_AUTHORIZATION_ID, generation),
    );
}

fn asked_since(fixture: &Fixture, before: usize) -> Vec<IntegrationAs> {
    fixture.cloud.grant_requests()[before..]
        .iter()
        .map(|request| {
            assert_eq!(request.provider.agent_login_provider(), Some(GITHUB));
            request.side
        })
        .collect()
}

#[test]
fn a_history_stops_recording_after_sixteen_changes() {
    let host = StepCredentialPick {
        source: CredentialPickSource::Host,
        side: None,
    };
    let mut history = None;
    assert!(record_pick(
        &mut history,
        IntegrationAs::Any,
        "first",
        Some(host.clone()),
        None
    ));
    for change in 1..=18 {
        let pick = (change % 2 == 0).then(|| host.clone());
        assert_eq!(
            record_pick(
                &mut history,
                IntegrationAs::Any,
                &format!("change-{change}"),
                pick,
                None
            ),
            change <= 16,
        );
    }
    let history = history.unwrap();
    assert_eq!(history.changes.len(), 16);
    assert_eq!(history.changes.last().unwrap().step, "change-16");
}

#[test]
fn a_file_reached_under_another_requirement_records_no_change() {
    let member = StepCredentialPick {
        source: CredentialPickSource::Credential {
            credential_id: Some(FAKE_GRANT_ID.to_owned()),
        },
        side: Some(IssuedTokenSide::Member),
    };
    let installation = StepCredentialPick {
        source: CredentialPickSource::OrgIntegration {
            authorization_id: CONNECTION_AUTHORIZATION_ID.to_owned(),
        },
        side: Some(IssuedTokenSide::Org),
    };
    let mut history = None;
    assert!(record_pick(
        &mut history,
        IntegrationAs::Any,
        "first",
        Some(member.clone()),
        None
    ));
    // A parent that requires `org` runs the same file: the installation answers its
    // requirement, which is no change of the pick recorded for `any`.
    assert!(!record_pick(
        &mut history,
        IntegrationAs::Org,
        "second",
        Some(installation),
        None
    ));
    let recorded = history.unwrap();
    assert_eq!(recorded.requirement, IntegrationAs::Any);
    assert_eq!(recorded.last, Some(member));
    assert!(recorded.changes.is_empty());
}

#[test]
fn any_reuses_the_installation_until_the_member_recovers_then_reuses_the_member() {
    let fixture = Fixture::new();
    list_github(&fixture);
    installation(&fixture, 1);
    fixture
        .cloud
        .answer_grant_token_at(GITHUB, IntegrationAs::Member, NEEDS_ATTENTION);
    let admission = fixture.admit(ASSIGNMENT);
    let offer = offer_with_grant_tokens(
        &EnvironmentSnapshot::new([] as [(&str, &str); 0]),
        None,
        Some(&admission.tokens),
        None,
    );
    let resolver = offer.commands.step_resolver().unwrap();
    let before = fixture.cloud.grant_requests().len();

    let first = resolver
        .resolve(request(
            "first",
            IntegrationProvider::Github,
            IntegrationAs::Any,
        ))
        .unwrap();
    let installation_file = token_file(&first, 1);
    assert_eq!(asked_since(&fixture, before), [IntegrationAs::Member]);

    fixture
        .cloud
        .answer_grant_token_at(GITHUB, IntegrationAs::Member, FakeGrantToken::Issue(2));
    let second = resolver
        .resolve(request(
            "second",
            IntegrationProvider::Github,
            IntegrationAs::Any,
        ))
        .unwrap();
    let member_file = token_file(&second, 2);
    assert_ne!(member_file, installation_file);

    let third = resolver
        .resolve(request(
            "third",
            IntegrationProvider::Github,
            IntegrationAs::Any,
        ))
        .unwrap();
    assert_eq!(token_file(&third, 2), member_file);
    assert_eq!(
        asked_since(&fixture, before),
        [IntegrationAs::Member, IntegrationAs::Member]
    );

    let tokens = resolver.tokens.upgrade().unwrap();
    let history = tokens.picks.history(WORKFLOW, IntegrationProvider::Github);
    let history = history.lock().unwrap().clone().unwrap();
    assert_eq!(
        history,
        StepCredentialHistory {
            requirement: IntegrationAs::Any,
            last: Some(StepCredentialPick {
                source: CredentialPickSource::Credential {
                    credential_id: Some(FAKE_GRANT_ID.to_owned())
                },
                side: Some(IssuedTokenSide::Member),
            }),
            changes: vec![StepCredentialChange {
                step: "second".to_owned(),
                from: Some(StepCredentialPick {
                    source: CredentialPickSource::OrgIntegration {
                        authorization_id: CONNECTION_AUTHORIZATION_ID.to_owned()
                    },
                    side: Some(IssuedTokenSide::Org),
                }),
                to: Some(StepCredentialPick {
                    source: CredentialPickSource::Credential {
                        credential_id: Some(FAKE_GRANT_ID.to_owned())
                    },
                    side: Some(IssuedTokenSide::Member),
                }),
                reason: CredentialPickReason::PreferredCredentialAvailable,
            }],
        }
    );
    assert!(!format!("{history:?}").contains(FAKE_GRANT_TOKEN_SENTINEL));

    drop(admission);
    let error = resolver
        .resolve(request(
            "ended",
            IntegrationProvider::Github,
            IntegrationAs::Any,
        ))
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::NotConnected);
    assert!(!member_file.exists());
}

#[test]
fn one_assignment_holds_distinct_files_for_any_and_org() {
    let fixture = Fixture::new();
    list_github(&fixture);
    installation(&fixture, 1);
    fixture
        .cloud
        .answer_grant_token_at(GITHUB, IntegrationAs::Member, FakeGrantToken::Issue(2));
    let admission = fixture.admit(ASSIGNMENT);
    let offer = offer_with_grant_tokens(
        &EnvironmentSnapshot::new([] as [(&str, &str); 0]),
        None,
        Some(&admission.tokens),
        None,
    );
    let resolver = offer.commands.step_resolver().unwrap();
    let before = fixture.cloud.grant_requests().len();

    let any = resolver
        .resolve(request(
            "root",
            IntegrationProvider::Github,
            IntegrationAs::Any,
        ))
        .unwrap();
    let org = resolver
        .resolve(request(
            "child",
            IntegrationProvider::Github,
            IntegrationAs::Org,
        ))
        .unwrap();
    assert_ne!(token_file(&any, 2), token_file(&org, 1));
    assert_eq!(asked_since(&fixture, before), [IntegrationAs::Org]);
}

#[test]
fn unavailable_cloud_preserves_a_held_token_and_only_unnamed_mode_falls_back() {
    let fixture = Fixture::new();
    list_github(&fixture);
    installation(&fixture, 1);
    fixture
        .cloud
        .answer_grant_token_at(GITHUB, IntegrationAs::Member, NEEDS_ATTENTION);
    let admitted = fixture.admit(ASSIGNMENT);
    let process = EnvironmentSnapshot::new([("GH_TOKEN", "service-github")]);
    let offer = offer_with_grant_tokens(&process, None, Some(&admitted.tokens), None);
    let resolver = offer.commands.step_resolver().unwrap();

    for side in [IntegrationAs::Member, IntegrationAs::Org] {
        fixture.cloud.answer_grant_token_at(GITHUB, side, NO_ANSWER);
    }
    let retry = resolver
        .resolve(request(
            "retry",
            IntegrationProvider::Github,
            IntegrationAs::Any,
        ))
        .unwrap();
    token_file(&retry, 1);
    drop(admitted);

    for (mode, expected) in [
        (None, Some(OsStr::new("service-github"))),
        (Some(CredentialMode::Cloud), None),
    ] {
        let admitted = fixture.admit_in(mode, ASSIGNMENT);
        let offer = offer_with_grant_tokens(&process, None, Some(&admitted.tokens), mode);
        let resolver = offer.commands.step_resolver().unwrap();
        let resolved = resolver
            .resolve(request(
                "no-token",
                IntegrationProvider::Github,
                IntegrationAs::Any,
            ))
            .unwrap();
        assert_eq!(
            resolved
                .get(OsStr::new("GH_TOKEN"))
                .map(OsString::as_os_str),
            expected
        );
        assert!(!resolved.contains_key(OsStr::new("GH_TOKEN_FILE")));
    }
}

#[test]
fn codex_uses_the_runner_login_for_any_and_the_mode_fallback_for_org() {
    let fixture = Fixture::new();
    fixture.list(&[]);
    let process = EnvironmentSnapshot::new([("CODEX_HOME", "/service/codex")]);
    let directory = LoginDirectory::beside(&fixture.state_path());

    for (mode, org_home) in [
        (None, Some(OsStr::new("/service/codex"))),
        (Some(CredentialMode::Cloud), None),
    ] {
        let admitted = fixture.admit_in(mode, ASSIGNMENT);
        directory::ensure_private_directory(directory.path()).unwrap();
        directory::ensure_private_directory(&directory.codex_home()).unwrap();
        directory::write_file(&codex::auth_path(&directory), b"{}", ".test-auth").unwrap();
        let offer =
            offer_with_grant_tokens(&process, Some(&directory), Some(&admitted.tokens), mode);
        let resolver = offer.commands.step_resolver().unwrap();
        let before = fixture.cloud.grant_requests().len();

        let any = resolver
            .resolve(request(
                "any",
                IntegrationProvider::Codex,
                IntegrationAs::Any,
            ))
            .unwrap();
        assert_eq!(
            any[OsStr::new("CODEX_HOME")],
            directory.codex_home().as_os_str()
        );
        let org = resolver
            .resolve(request(
                "org",
                IntegrationProvider::Codex,
                IntegrationAs::Org,
            ))
            .unwrap();
        assert_eq!(
            org.get(OsStr::new("CODEX_HOME")).map(OsString::as_os_str),
            org_home
        );
        assert_eq!(asked_since(&fixture, before), []);
    }
}

#[tokio::test]
async fn an_earlier_steps_file_keeps_its_own_refresh_after_any_promotes() {
    let fixture = Fixture::new();
    list_github(&fixture);
    fixture
        .cloud
        .answer_grant_token_at(GITHUB, IntegrationAs::Member, NEEDS_ATTENTION);
    let (sleeper, mut sleeps) = controlled_sleeper();
    let wait = Duration::from_secs(60);
    fixture
        .cloud
        .issue_grant_tokens_with(wait, sleeper.utc_now() + time::Duration::hours(1));
    let mut admission = fixture.admit(ASSIGNMENT);
    let readiness = readiness_path(&fixture.state_path());
    let recorded = fs::read(&readiness).unwrap();
    let offer = offer_with_grant_tokens(
        &EnvironmentSnapshot::new([] as [(&str, &str); 0]),
        None,
        Some(&admission.tokens),
        None,
    );
    let resolver = offer.commands.step_resolver().unwrap();
    admission.tokens.keep_current(sleeper);

    // No token was issued at admission. A step acquires the installation
    // token and queues its refresh while the assignment is already running.
    installation(&fixture, 1);
    let first = resolver
        .resolve(request(
            "first",
            IntegrationProvider::Github,
            IntegrationAs::Any,
        ))
        .unwrap();
    let installation_file = token_file(&first, 1);
    let (first_wait, _) = with_watchdog(sleeps.recv()).await.unwrap().unwrap();
    assert_eq!(first_wait, wait);

    fixture
        .cloud
        .answer_grant_token_at(GITHUB, IntegrationAs::Member, FakeGrantToken::Issue(2));
    let second = resolver
        .resolve(request(
            "second",
            IntegrationProvider::Github,
            IntegrationAs::Any,
        ))
        .unwrap();
    let member_file = token_file(&second, 2);
    assert_ne!(installation_file, member_file);
    let (next_wait, advance) = with_watchdog(sleeps.recv()).await.unwrap().unwrap();
    assert_eq!(next_wait, wait);
    installation(&fixture, 3);
    let before = fixture.cloud.grant_requests().len();
    advance.release();

    let (_, advance) = with_watchdog(sleeps.recv()).await.unwrap().unwrap();
    assert_eq!(
        asked_since(&fixture, before),
        [IntegrationAs::Org, IntegrationAs::Member]
    );
    assert_eq!(
        fs::read_to_string(&installation_file).unwrap(),
        fake_grant_token(GITHUB, 3)
    );
    assert_eq!(
        fs::read_to_string(&member_file).unwrap(),
        fake_grant_token(GITHUB, 2)
    );
    assert_eq!(fs::read(&readiness).unwrap(), recorded);

    fixture.cloud.answer_grant_token_at(
        GITHUB,
        IntegrationAs::Org,
        FakeGrantToken::Fail(GrantTokenFailure::Refused(GrantTokenRefusal::Revoked)),
    );
    advance.release();
    let (_, _advance) = with_watchdog(sleeps.recv()).await.unwrap().unwrap();
    assert!(!installation_file.exists());
    assert_eq!(
        fs::read_to_string(&member_file).unwrap(),
        fake_grant_token(GITHUB, 2)
    );
    assert_eq!(fs::read(&readiness).unwrap(), recorded);
}
