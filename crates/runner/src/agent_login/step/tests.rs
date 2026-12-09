use std::ffi::{OsStr, OsString};
use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::PathBuf;
use std::time::Duration;

use useful_execution::{
    ClaudeCodeCloudProvider, EnvironmentSnapshot, StepCredentialObservation, StepCredentialOutcome,
};

use super::*;
use crate::agent_login::cloud::{
    CloudFailure, GrantProvider, GrantTokenFailure, GrantTokenRefusal, HostDeclaration,
    ListedProvider, SecretFailure, SecretRefusal, TokenFailureRefusal, TokenFailureReportFailure,
};
use crate::agent_login::directory;
use crate::agent_login::grant_token::CloudWaits;
use crate::agent_login::grant_token::tests::{ASSIGNMENT, Fixture, INSTALLATION_ID};
use crate::agent_login::offer_with_grant_tokens;
use crate::agent_login::readiness::readiness_path;
use crate::agent_login::sign_in::FAKE_SIGN_IN_ID;
use crate::control_protocol::{AgentLoginProvider, CredentialMode, OverviewCloudWaitStep};
use crate::service::FAKE_GRANT_ID;
use crate::service::{
    FAKE_GRANT_TOKEN_SENTINEL, FakeAgentLoginCloud, FakeGrantToken, controlled_sleeper,
    fake_grant_token, with_watchdog,
};

const GITHUB: AgentLoginProvider = AgentLoginProvider::Github;
const CLAUDE_CODE: IntegrationProvider = IntegrationProvider::ClaudeCode;
const WORKFLOW: &str = "workflow.yaml";
const UNAUTHORIZED: FakeGrantToken =
    FakeGrantToken::Fail(GrantTokenFailure::Refused(GrantTokenRefusal::Unauthorized));
const NO_ANSWER: FakeGrantToken =
    FakeGrantToken::Fail(GrantTokenFailure::Cloud(CloudFailure::Transport));

fn needs_attention(reason: CredentialReason) -> FakeGrantToken {
    FakeGrantToken::Fail(GrantTokenFailure::NeedsAttention(reason))
}

fn request(
    step: &str,
    provider: IntegrationProvider,
    side: IntegrationAs,
) -> StepCredentialRequest {
    StepCredentialRequest {
        workflow_path: WORKFLOW.to_owned(),
        step: step.to_owned(),
        requirements: vec![declared_requirement(provider, side)],
        withheld: Vec::new(),
        secrets: Vec::new(),
        retrying_credential_wait: false,
        agent: None,
    }
}

fn secret_request(step: &str, keys: &[&str]) -> StepCredentialRequest {
    StepCredentialRequest {
        workflow_path: WORKFLOW.to_owned(),
        step: step.to_owned(),
        requirements: Vec::new(),
        withheld: Vec::new(),
        secrets: keys
            .iter()
            .map(|key| ((*key).to_owned(), IntegrationAs::Any))
            .collect(),
        retrying_credential_wait: false,
        agent: None,
    }
}

fn declared_requirement(
    provider: IntegrationProvider,
    side: IntegrationAs,
) -> StepCredentialRequirement {
    StepCredentialRequirement {
        provider,
        side,
        declared: true,
        names: provider
            .step_credential_names()
            .iter()
            .copied()
            .map(str::to_owned)
            .collect(),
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
        FakeGrantToken::IssueFrom(INSTALLATION_ID, generation),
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
fn a_credential_probe_asks_cloud_without_recording_a_pick() {
    let fixture = Fixture::new();
    list_github(&fixture);
    let admission = fixture.admit(ASSIGNMENT);
    let offer = offer_with_grant_tokens(
        &EnvironmentSnapshot::new([] as [(&str, &str); 0]),
        None,
        Some(&admission.tokens),
        Vec::new(),
        None,
    );
    let resolver = offer.commands.step_resolver().unwrap();
    let provider = IntegrationProvider::Github;
    let side = IntegrationAs::Org;
    let tokens = resolver.tokens.upgrade().unwrap();
    let before = fixture.cloud.grant_requests().len();

    let requirement = declared_requirement(provider, side);
    assert!(!resolver.probe(&requirement).unwrap());
    assert_eq!(asked_since(&fixture, before), [side]);
    assert!(tokens.picks.snapshot().is_empty());

    installation(&fixture, 1);
    assert!(resolver.probe(&requirement).unwrap());
    assert_eq!(asked_since(&fixture, before), [side, side]);
    assert!(tokens.picks.snapshot().is_empty());

    let answer = resolver
        .resolve(request("publish", provider, side))
        .unwrap();
    assert_eq!(answer.outcomes[&provider], StepCredentialOutcome::Met);
    token_file(&answer.environment, 1);
    assert_eq!(tokens.picks.snapshot().len(), 1);
}

#[test]
fn a_history_stops_recording_after_sixteen_changes() {
    let host = StepCredentialPick {
        source: CredentialPickSource::Host,
        side: None,
        replaced_integration: None,
    };
    let mut history = None;
    assert!(record_pick(
        &mut history,
        IntegrationAs::Any,
        "first",
        Some(host.clone()),
        None,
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
                None,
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
        replaced_integration: None,
    };
    let installation = StepCredentialPick {
        source: CredentialPickSource::OrgIntegration {
            installation_id: INSTALLATION_ID.to_owned(),
        },
        side: Some(IssuedTokenSide::Org),
        replaced_integration: None,
    };
    let mut history = None;
    assert!(record_pick(
        &mut history,
        IntegrationAs::Any,
        "first",
        Some(member.clone()),
        None,
        None
    ));
    // A parent that requires `org` runs the same file: the installation answers its
    // requirement, which is no change of the pick recorded for `any`.
    assert!(!record_pick(
        &mut history,
        IntegrationAs::Org,
        "second",
        Some(installation),
        None,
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
    fixture.cloud.answer_grant_token_at(
        GITHUB,
        IntegrationAs::Member,
        needs_attention(CredentialReason::Expired),
    );
    let admission = fixture.admit(ASSIGNMENT);
    let offer = offer_with_grant_tokens(
        &EnvironmentSnapshot::new([] as [(&str, &str); 0]),
        None,
        Some(&admission.tokens),
        Vec::new(),
        None,
    );
    let resolver = offer.commands.step_resolver().unwrap();
    let before = fixture.cloud.grant_requests().len();
    fixture.cloud.answer_grant_token_at(
        GITHUB,
        IntegrationAs::Member,
        needs_attention(CredentialReason::Expired),
    );

    let first = resolver
        .resolve(request(
            "first",
            IntegrationProvider::Github,
            IntegrationAs::Any,
        ))
        .unwrap();
    let installation_file = token_file(&first.environment, 1);
    assert_eq!(
        first.outcomes[&IntegrationProvider::Github],
        StepCredentialOutcome::Met
    );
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
    let member_file = token_file(&second.environment, 2);
    assert_ne!(member_file, installation_file);

    let third = resolver
        .resolve(request(
            "third",
            IntegrationProvider::Github,
            IntegrationAs::Any,
        ))
        .unwrap();
    assert_eq!(token_file(&third.environment, 2), member_file);
    assert_eq!(
        asked_since(&fixture, before),
        [IntegrationAs::Member, IntegrationAs::Member]
    );

    let tokens = resolver.tokens.upgrade().unwrap();
    let history = tokens.picks.history(
        WORKFLOW,
        CredentialKey::Integration(IntegrationProvider::Github),
    );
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
                replaced_integration: None,
            }),
            changes: vec![StepCredentialChange {
                step: "second".to_owned(),
                from: Some(StepCredentialPick {
                    source: CredentialPickSource::OrgIntegration {
                        installation_id: INSTALLATION_ID.to_owned()
                    },
                    side: Some(IssuedTokenSide::Org),
                    replaced_integration: None,
                }),
                to: Some(StepCredentialPick {
                    source: CredentialPickSource::Credential {
                        credential_id: Some(FAKE_GRANT_ID.to_owned())
                    },
                    side: Some(IssuedTokenSide::Member),
                    replaced_integration: None,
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
        Vec::new(),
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
    assert_ne!(
        token_file(&any.environment, 2),
        token_file(&org.environment, 1)
    );
    assert_eq!(asked_since(&fixture, before), [IntegrationAs::Org]);
}

#[test]
fn a_provider_omitted_at_admission_is_asked_for_at_the_step() {
    let fixture = Fixture::new();
    fixture.list(&[]);
    let admission = fixture.admit(ASSIGNMENT);
    let offer = offer_with_grant_tokens(
        &EnvironmentSnapshot::default(),
        None,
        Some(&admission.tokens),
        Vec::new(),
        None,
    );
    let resolver = offer.commands.step_resolver().unwrap();
    assert!(fixture.cloud.grant_requests().is_empty());

    fixture
        .cloud
        .answer_grant_token(GITHUB, FakeGrantToken::Issue(2));
    let resolved = resolver
        .resolve(request(
            "first",
            IntegrationProvider::Github,
            IntegrationAs::Member,
        ))
        .unwrap();

    assert_eq!(asked_since(&fixture, 0), [IntegrationAs::Member]);
    token_file(&resolved.environment, 2);
    assert_eq!(
        resolved.outcomes[&IntegrationProvider::Github],
        StepCredentialOutcome::Met
    );
}

const JIRA_NAMES: [&str; 2] = ["JIRA_TOKEN", "JIRA_TOKEN_FILE"];

fn list_jira_for_steps(fixture: &Fixture) {
    fixture
        .cloud
        .answer_credential_providers(Ok(vec![ListedProvider {
            provider: "jira".to_owned(),
            token: JIRA_NAMES[0].to_owned(),
            token_file: JIRA_NAMES[1].to_owned(),
        }]));
}

#[test]
fn a_declared_listed_provider_is_resolved_at_its_side_and_withheld_with_its_names() {
    let fixture = Fixture::new();
    fixture.list(&[]);
    let admission = fixture.admit(ASSIGNMENT);
    let offer = offer_with_grant_tokens(
        &EnvironmentSnapshot::default(),
        None,
        Some(&admission.tokens),
        Vec::new(),
        None,
    );
    let resolver = offer.commands.step_resolver().unwrap();
    let provider = IntegrationProvider::parse("jira").unwrap();
    let grant = GrantProvider::listed("jira").unwrap();
    assert!(fixture.cloud.grant_requests().is_empty());

    list_jira_for_steps(&fixture);
    fixture.cloud.answer_grant_token_at(
        grant.clone(),
        IntegrationAs::Org,
        FakeGrantToken::Issue(2),
    );
    let answer = resolver
        .resolve(request("first", provider, IntegrationAs::Org))
        .unwrap();
    let requests = fixture.cloud.grant_requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].provider, grant);
    assert_eq!(requests[0].side, IntegrationAs::Org);
    assert_eq!(answer.outcomes[&provider], StepCredentialOutcome::Met);
    assert_eq!(answer.provider_names[&provider], JIRA_NAMES);
    let token = fake_grant_token(grant, 2);
    assert_eq!(
        answer.environment[OsStr::new(JIRA_NAMES[0])],
        token.as_str()
    );
    assert_eq!(
        fs::read(PathBuf::from(
            &answer.environment[OsStr::new(JIRA_NAMES[1])]
        ))
        .unwrap(),
        token.as_bytes()
    );
    let tokens = resolver.tokens.upgrade().unwrap();
    let picks = tokens.picks.snapshot();
    assert_eq!(picks.len(), 1);
    assert_eq!(
        picks[0].source,
        CredentialPickSource::Credential {
            credential_id: Some(FAKE_GRANT_ID.to_owned())
        }
    );

    let mut withheld_request = request("second", provider, IntegrationAs::Org);
    withheld_request.requirements.clear();
    withheld_request.withheld.push(provider);
    let withheld = resolver.resolve(withheld_request).unwrap();
    assert_eq!(withheld.provider_names[&provider], JIRA_NAMES);
    assert!(withheld.environment.is_empty());
    assert!(withheld.outcomes.is_empty());
    assert_eq!(tokens.picks.snapshot().len(), 1);
    assert_eq!(fixture.cloud.grant_requests().len(), 1);
    assert_eq!(fixture.cloud.credential_providers_requests().len(), 1);
}

#[test]
fn an_unlisted_provider_is_missing_but_a_later_probe_can_find_it() {
    let fixture = Fixture::new();
    fixture.list(&[]);
    fixture.cloud.answer_credential_providers(Ok(Vec::new()));
    let admission = fixture.admit(ASSIGNMENT);
    let offer = offer_with_grant_tokens(
        &EnvironmentSnapshot::default(),
        None,
        Some(&admission.tokens),
        Vec::new(),
        None,
    );
    let resolver = offer.commands.step_resolver().unwrap();
    let provider = IntegrationProvider::parse("jira").unwrap();
    let answer = resolver
        .resolve(request("first", provider, IntegrationAs::Org))
        .unwrap();
    assert_eq!(
        answer.outcomes[&provider],
        StepCredentialOutcome::unmet(CredentialWaitReason::Missing)
    );
    assert!(fixture.cloud.grant_requests().is_empty());

    list_jira_for_steps(&fixture);
    fixture.cloud.answer_grant_token_at(
        GrantProvider::listed("jira").unwrap(),
        IntegrationAs::Org,
        FakeGrantToken::Issue(2),
    );
    let requirement = declared_requirement(provider, IntegrationAs::Org);
    assert!(resolver.probe(&requirement).unwrap());
}

#[test]
fn a_listed_requirement_cannot_use_a_coding_agent_key() {
    let fixture = Fixture::new();
    fixture.list(&[]);
    let admission = fixture.admit(ASSIGNMENT);
    let offer = offer_with_grant_tokens(
        &EnvironmentSnapshot::default(),
        None,
        Some(&admission.tokens),
        Vec::new(),
        None,
    );
    let resolver = offer.commands.step_resolver().unwrap();
    let provider = IntegrationProvider::parse("anthropic").unwrap();
    fixture.cloud.answer_grant_token_at(
        GrantProvider::token_service("anthropic").unwrap(),
        IntegrationAs::Org,
        FakeGrantToken::IssueIntegrationToken(1),
    );

    let answer = resolver
        .resolve(request("first", provider, IntegrationAs::Org))
        .unwrap();
    assert_eq!(
        answer.outcomes[&provider],
        StepCredentialOutcome::unmet(CredentialWaitReason::Missing)
    );
    assert!(answer.environment.is_empty());
    assert!(answer.provider_names.is_empty());
    assert!(fixture.cloud.grant_requests().is_empty());
}

#[test]
fn a_strict_linear_requirement_reports_the_failure_that_answered_it() {
    let fixture = Fixture::new();
    fixture.list(&["linear"]);
    let admission = fixture.admit(ASSIGNMENT);
    let offer = offer_with_grant_tokens(
        &EnvironmentSnapshot::default(),
        None,
        Some(&admission.tokens),
        Vec::new(),
        None,
    );
    let resolver = offer.commands.step_resolver().unwrap();
    let provider = IntegrationProvider::Linear;
    for (failure, expected) in [
        (
            GrantTokenFailure::Refused(GrantTokenRefusal::Unauthorized),
            StepCredentialOutcome::unmet(CredentialWaitReason::Missing),
        ),
        (
            GrantTokenFailure::NeedsAttention(CredentialReason::Expired),
            StepCredentialOutcome::unmet(CredentialWaitReason::Expired),
        ),
        (
            GrantTokenFailure::Refused(GrantTokenRefusal::ProviderUnavailable),
            StepCredentialOutcome::unmet(CredentialWaitReason::Missing),
        ),
        (
            GrantTokenFailure::Refused(GrantTokenRefusal::AssignmentNotCurrent),
            StepCredentialOutcome::Unanswered,
        ),
    ] {
        fixture.cloud.answer_grant_token_at(
            AgentLoginProvider::Linear,
            IntegrationAs::Member,
            FakeGrantToken::Fail(failure),
        );
        let answer = resolver
            .resolve(request("strict", provider, IntegrationAs::Member))
            .unwrap();
        assert_eq!(answer.outcomes, [(provider, expected)].into());
        assert!(answer.environment.is_empty());
    }
}

#[test]
fn a_requirement_with_no_member_can_wait_only_for_other_sides() {
    let fixture = Fixture::new();
    fixture.list(&["linear"]);
    let admission = fixture.admit(ASSIGNMENT);
    let directory = LoginDirectory::beside(&fixture.state_path());
    let offer = offer_with_grant_tokens(
        &EnvironmentSnapshot::default(),
        Some(&directory),
        Some(&admission.tokens),
        Vec::new(),
        None,
    );
    let resolver = offer.commands.step_resolver().unwrap();
    for (provider, grant_provider) in [
        (
            IntegrationProvider::Linear,
            GrantProvider::try_from(AgentLoginProvider::Linear).unwrap(),
        ),
        (
            IntegrationProvider::Codex,
            GrantProvider::token_service("openai").unwrap(),
        ),
    ] {
        for (side, failure, expected) in [
            (
                IntegrationAs::Member,
                GrantTokenFailure::Refused(GrantTokenRefusal::NoMember),
                StepCredentialOutcome::Unavailable,
            ),
            (
                IntegrationAs::Any,
                GrantTokenFailure::RefusedWithoutMember(GrantTokenRejection::NeedsAttention(
                    CredentialReason::Expired,
                )),
                StepCredentialOutcome::Unmet {
                    reason: CredentialWaitReason::Expired,
                    resets_at: None,
                    no_member: true,
                },
            ),
            (
                IntegrationAs::Any,
                GrantTokenFailure::NeedsAttention(CredentialReason::Expired),
                StepCredentialOutcome::unmet(CredentialWaitReason::Expired),
            ),
        ] {
            fixture.cloud.answer_grant_token_at(
                grant_provider.clone(),
                side,
                FakeGrantToken::Fail(failure),
            );
            let answer = resolver.resolve(request("build", provider, side)).unwrap();
            assert_eq!(answer.outcomes, [(provider, expected)].into(), "{side:?}");
            assert!(answer.environment.is_empty());
        }
    }
}

#[test]
fn the_run_actor_question_caches_only_a_cloud_answer() {
    for (mode, has_member) in [(None, false), (Some(CredentialMode::Cloud), true)] {
        let fixture = Fixture::new();
        let admission = fixture.admit_in(mode, ASSIGNMENT);
        let offer = offer_with_grant_tokens(
            &EnvironmentSnapshot::default(),
            None,
            Some(&admission.tokens),
            Vec::new(),
            mode,
        );
        let resolver = offer.commands.step_resolver().unwrap();

        fixture
            .cloud
            .answer_assignment_has_member(Err(CloudFailure::Transport));
        assert_eq!(
            resolver.run_has_no_member().unwrap_err().kind(),
            io::ErrorKind::Other,
        );
        assert_eq!(fixture.cloud.assignment_has_member_requests(), 1);

        fixture.cloud.answer_assignment_has_member(Ok(has_member));
        assert_eq!(resolver.run_has_no_member().unwrap(), !has_member);
        assert_eq!(fixture.cloud.assignment_has_member_requests(), 2);

        fixture.cloud.answer_assignment_has_member(Ok(!has_member));
        assert_eq!(resolver.run_has_no_member().unwrap(), !has_member);
        assert_eq!(fixture.cloud.assignment_has_member_requests(), 2);
    }

    let fixture = Fixture::new();
    let admission = fixture.admit(ASSIGNMENT);
    // Host admission does not build a step resolver. Give the host-mode resolver
    // a live hold so an accidental Cloud call would reach the fake Cloud.
    let host_resolver = StepResolver::new(
        &EnvironmentSnapshot::default(),
        None,
        &AdmittedMode::Host,
        &admission.tokens,
        Vec::new(),
    )
    .unwrap();
    fixture.cloud.answer_assignment_has_member(Ok(false));
    assert!(!host_resolver.run_has_no_member().unwrap());
    assert_eq!(fixture.cloud.assignment_has_member_requests(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_codex_sign_in_keeps_its_wait_when_the_key_refusal_says_no_member() {
    // A wait names a side, so a requirement only a member meets keeps the member.
    for (side, key_refusal, no_member) in [
        (
            IntegrationAs::Any,
            GrantTokenFailure::RefusedWithoutMember(GrantTokenRejection::Refused(
                GrantTokenRefusal::Unauthorized,
            )),
            true,
        ),
        (
            IntegrationAs::Member,
            GrantTokenFailure::Refused(GrantTokenRefusal::NoMember),
            false,
        ),
    ] {
        let fixture = Fixture::with_sign_ins(&[]);
        fixture.list(&[]);
        fixture.install_codex_sign_in(1);
        let mode = Some(CredentialMode::Cloud);
        let admission = admit_sign_in_fixture(&fixture, mode);
        let directory = LoginDirectory::beside(&fixture.state_path());
        let offer = offer_with_grant_tokens(
            &EnvironmentSnapshot::default(),
            Some(&directory),
            Some(&admission.tokens),
            Vec::new(),
            mode,
        );
        let resolver = offer.commands.step_resolver().unwrap();
        let provider = IntegrationProvider::Codex;
        let request = request("agent", provider, side);
        let first = resolver.resolve(request.clone()).unwrap();
        assert_eq!(first.outcomes[&provider], StepCredentialOutcome::Met);
        let [lease] = first.leases.try_into().unwrap();
        resolver
            .release(lease, Some(HarnessLoginOutcome::Refused))
            .unwrap();

        fixture.cloud.answer_grant_token_at(
            GrantProvider::token_service("openai").unwrap(),
            side,
            FakeGrantToken::Fail(key_refusal),
        );
        let blocked = resolver.resolve(request).unwrap();
        assert_eq!(
            blocked.outcomes[&provider],
            StepCredentialOutcome::Unmet {
                reason: CredentialWaitReason::Refused,
                resets_at: None,
                no_member,
            },
            "{side:?}"
        );
    }
}

#[test]
fn a_missing_passthrough_credential_is_only_unmet_in_cloud_mode() {
    let fixture = Fixture::new();
    fixture.list(&[]);
    let provider = IntegrationProvider::Linear;
    let mut request = request("forwarded", provider, IntegrationAs::Any);
    request.requirements[0].declared = false;

    for (mode, outcome) in [
        (None, None),
        (
            Some(CredentialMode::Cloud),
            Some(StepCredentialOutcome::unmet(CredentialWaitReason::Missing)),
        ),
    ] {
        let admission = fixture.admit_in(mode, ASSIGNMENT);
        let offer = offer_with_grant_tokens(
            &EnvironmentSnapshot::default(),
            None,
            Some(&admission.tokens),
            Vec::new(),
            mode,
        );
        let resolver = offer.commands.step_resolver().unwrap();
        let answer = resolver.resolve(request.clone()).unwrap();
        assert_eq!(answer.outcomes.get(&provider).copied(), outcome);
        assert!(answer.environment.is_empty());
    }
}

fn forwarded_agent_request(
    provider: IntegrationProvider,
    login_variable: &str,
) -> StepCredentialRequest {
    let mut request = request("agent", provider, IntegrationAs::Any);
    request.agent = Some(provider);
    request.requirements[0].declared = false;
    request.requirements[0].names = vec![login_variable.to_owned()];
    request
}

#[test]
fn a_steps_own_coding_agent_with_nothing_to_use_is_missing() {
    for (provider, variable) in [
        (IntegrationProvider::Codex, CODEX_LOGIN_VARIABLE),
        (CLAUDE_CODE, CLAUDE_CODE_LOGIN_VARIABLE),
    ] {
        let fixture = Fixture::new();
        fixture.list(&[]);
        let home = tempfile::tempdir().unwrap();
        let process = EnvironmentSnapshot::new([("HOME", home.path().as_os_str())]);
        let request = forwarded_agent_request(provider, variable);

        for mode in [None, Some(CredentialMode::Cloud)] {
            let admission = fixture.admit_in(mode, ASSIGNMENT);
            let offer = offer_with_grant_tokens(
                &process,
                Some(&LoginDirectory::beside(&fixture.state_path())),
                Some(&admission.tokens),
                Vec::new(),
                mode,
            );
            let resolver = offer.commands.step_resolver().unwrap();
            let answer = resolver.resolve(request.clone()).unwrap();
            assert_eq!(
                answer.outcomes,
                [(
                    provider,
                    StepCredentialOutcome::unmet(CredentialWaitReason::Missing),
                )]
                .into(),
                "{provider:?} in {mode:?}"
            );
            assert!(answer.environment.is_empty());

            if mode.is_none() {
                let command = StepCredentialRequest {
                    agent: None,
                    ..request.clone()
                };
                let answer = resolver.resolve(command).unwrap();
                assert!(answer.outcomes.is_empty());
                assert!(answer.environment.is_empty());
            }
        }
    }
}

#[test]
fn a_host_login_file_answers_a_steps_own_coding_agent_only_with_no_mode() {
    for (provider, variable, directory, file) in [
        (
            IntegrationProvider::Codex,
            CODEX_LOGIN_VARIABLE,
            ".codex",
            "auth.json",
        ),
        (
            CLAUDE_CODE,
            CLAUDE_CODE_LOGIN_VARIABLE,
            ".claude",
            ".credentials.json",
        ),
    ] {
        let fixture = Fixture::new();
        fixture.list(&[]);
        let home = tempfile::tempdir().unwrap();
        let process = EnvironmentSnapshot::new([("HOME", home.path().as_os_str())]);
        let request = forwarded_agent_request(provider, variable);

        for (mode, expected) in [
            (None, StepCredentialOutcome::Met),
            (
                Some(CredentialMode::Cloud),
                StepCredentialOutcome::unmet(CredentialWaitReason::Missing),
            ),
        ] {
            let admission = fixture.admit_in(mode, ASSIGNMENT);
            let offer = offer_with_grant_tokens(
                &process,
                Some(&LoginDirectory::beside(&fixture.state_path())),
                Some(&admission.tokens),
                Vec::new(),
                mode,
            );
            let resolver = offer.commands.step_resolver().unwrap();
            if mode.is_none() {
                let requirement = &request.requirements[0];
                assert!(!resolver.probe(requirement).unwrap());
                let directory = home.path().join(directory);
                fs::create_dir(&directory).unwrap();
                fs::write(directory.join(file), []).unwrap();
                assert!(resolver.probe(requirement).unwrap());
            }

            let answer = resolver.resolve(request.clone()).unwrap();
            assert_eq!(
                answer.outcomes,
                [(provider, expected)].into(),
                "{provider:?} in {mode:?}"
            );
            assert!(answer.environment.is_empty());
            if mode.is_none() {
                let picks = resolver.tokens.upgrade().unwrap().picks.snapshot();
                let [pick] = picks.as_slice() else {
                    panic!("expected one host pick, got {picks:?}");
                };
                assert_eq!(pick.source, CredentialPickSource::Host);
                assert_eq!(
                    answer.identities[&provider],
                    StepCredentialIdentity::Unidentified
                );
            }
        }
    }
}

#[test]
fn a_host_login_file_does_not_answer_a_declared_coding_agent() {
    let fixture = Fixture::new();
    fixture.list(&[]);
    let home = tempfile::tempdir().unwrap();
    let directory = home.path().join(".claude");
    fs::create_dir(&directory).unwrap();
    fs::write(directory.join(".credentials.json"), []).unwrap();
    let process = EnvironmentSnapshot::new([("HOME", home.path().as_os_str())]);
    let admission = fixture.admit_in(None, ASSIGNMENT);
    let offer = offer_with_grant_tokens(
        &process,
        Some(&LoginDirectory::beside(&fixture.state_path())),
        Some(&admission.tokens),
        Vec::new(),
        None,
    );
    let resolver = offer.commands.step_resolver().unwrap();
    let mut request = forwarded_agent_request(CLAUDE_CODE, CLAUDE_CODE_LOGIN_VARIABLE);
    request.requirements[0].declared = true;

    assert!(!resolver.probe(&request.requirements[0]).unwrap());
    let answer = resolver.resolve(request).unwrap();
    assert_eq!(
        answer.outcomes[&CLAUDE_CODE],
        StepCredentialOutcome::unmet(CredentialWaitReason::Missing)
    );
    let picks = resolver.tokens.upgrade().unwrap().picks.snapshot();
    assert!(
        picks
            .iter()
            .all(|pick| pick.source != CredentialPickSource::Host),
        "{picks:?}"
    );
}

fn admit_sign_in_fixture(
    fixture: &Fixture,
    mode: Option<CredentialMode>,
) -> crate::agent_login::setup::AdmissionSetup {
    // Serving performs admission on a blocking thread, including the Claude
    // Code status probe which drives its child process on the runner runtime.
    tokio::task::block_in_place(|| fixture.admit_in(mode, ASSIGNMENT))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_native_login_lease_holds_the_install_and_notes_exactly_one_use() {
    use crate::agent_login::readiness::UseOutcome;
    use crate::agent_login::setup::SetupOutcome;
    use useful_execution::CLAUDE_CODE_LOGIN_VARIABLE;

    let fixture = Fixture::with_sign_ins(&[]);
    fixture.list(&[]);
    let sign_in = fixture.install_sign_in(2);
    let admission = admit_sign_in_fixture(&fixture, Some(CredentialMode::Cloud));
    let directory = LoginDirectory::beside(&fixture.state_path());
    let offer = offer_with_grant_tokens(
        &EnvironmentSnapshot::default(),
        Some(&directory),
        Some(&admission.tokens),
        Vec::new(),
        Some(CredentialMode::Cloud),
    );
    let resolver = offer.commands.step_resolver().unwrap();
    let tokens = resolver.tokens.upgrade().unwrap();
    let setup = tokens.setup.upgrade().unwrap();
    let provider = IntegrationProvider::ClaudeCode;

    assert!(
        resolver
            .probe(&declared_requirement(provider, IntegrationAs::Any))
            .unwrap()
    );
    assert!(!setup.holds.lock().holds_sign_in(FAKE_SIGN_IN_ID));
    let mut answer = resolver
        .resolve(request("agent", provider, IntegrationAs::Any))
        .unwrap();
    assert_eq!(answer.outcomes[&provider], StepCredentialOutcome::Met);
    assert_eq!(answer.private_directories, [sign_in]);
    assert!(
        answer
            .environment
            .contains_key(OsStr::new(CLAUDE_CODE_LOGIN_VARIABLE))
    );
    assert_eq!(answer.leases.len(), 1);
    let lease = answer.leases.remove(0);
    assert_eq!(lease.variable, CLAUDE_CODE_LOGIN_VARIABLE);
    assert!(setup.holds.lock().holds_sign_in(FAKE_SIGN_IN_ID));
    assert_eq!(
        answer.identities[&provider],
        StepCredentialIdentity::NativeLogin {
            id: FAKE_SIGN_IN_ID.into(),
            generation: 2,
        }
    );
    resolver
        .release(
            StepCredentialLease {
                id: "unknown".into(),
                ..lease.clone()
            },
            Some(HarnessLoginOutcome::Refused),
        )
        .unwrap();
    assert!(setup.holds.lock().holds_sign_in(FAKE_SIGN_IN_ID));
    resolver
        .release(lease.clone(), Some(HarnessLoginOutcome::Accepted))
        .unwrap();
    resolver
        .release(lease, Some(HarnessLoginOutcome::Refused))
        .unwrap();
    assert!(!setup.holds.lock().holds_sign_in(FAKE_SIGN_IN_ID));
    let SetupOutcome::Recorded(readiness) = setup.run_pass().await else {
        panic!("the readiness pass did not record");
    };
    let login = readiness
        .sign_ins
        .iter()
        .find(|sign_in| sign_in.id == FAKE_SIGN_IN_ID)
        .unwrap();
    assert_eq!(login.generation, 2);
    assert_eq!(login.last_use, Some(UseOutcome::Accepted));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_exhausted_native_login_waits_for_reset_replacement_or_retry() {
    use crate::agent_login::setup::SetupOutcome;
    use useful_execution::CLAUDE_CODE_LOGIN_VARIABLE;

    let fixture = Fixture::with_sign_ins(&[]);
    fixture.list(&[]);
    fixture.install_sign_in(1);
    let admission = admit_sign_in_fixture(&fixture, Some(CredentialMode::Cloud));
    let directory = LoginDirectory::beside(&fixture.state_path());
    let offer = offer_with_grant_tokens(
        &EnvironmentSnapshot::default(),
        Some(&directory),
        Some(&admission.tokens),
        Vec::new(),
        Some(CredentialMode::Cloud),
    );
    let resolver = offer.commands.step_resolver().unwrap();
    let setup = resolver.tokens.upgrade().unwrap().setup.upgrade().unwrap();
    let provider = IntegrationProvider::ClaudeCode;
    let request = request("agent", provider, IntegrationAs::Member);
    let requirement = &request.requirements[0];
    let use_login = |request: StepCredentialRequest, outcome| {
        let answer = resolver.resolve(request).unwrap();
        assert_eq!(answer.outcomes[&provider], StepCredentialOutcome::Met);
        assert!(
            answer
                .environment
                .contains_key(OsStr::new(CLAUDE_CODE_LOGIN_VARIABLE))
        );
        assert_eq!(answer.leases.len(), 1);
        let identity = answer.identities[&provider].clone();
        resolver
            .release(answer.leases.into_iter().next().unwrap(), outcome)
            .unwrap();
        identity
    };
    let future = 4_102_444_800;
    let failed_identity = use_login(
        request.clone(),
        Some(HarnessLoginOutcome::Exhausted {
            resets_at: Some(future),
        }),
    );
    let failed = FailedStepCredential {
        identity: failed_identity,
        failed_at: "2026-12-01T12:00:00Z".into(),
    };
    let assert_exhausted = || {
        let blocked = resolver.resolve(request.clone()).unwrap();
        assert_eq!(
            blocked.outcomes[&provider],
            StepCredentialOutcome::Unmet {
                reason: CredentialWaitReason::Exhausted,
                resets_at: Some(future),
                no_member: false,
            }
        );
        assert!(blocked.environment.is_empty());
        assert!(blocked.leases.is_empty());
        assert!(!resolver.probe(requirement).unwrap());
        assert!(!resolver.probe_repair(requirement, &failed).unwrap());
    };

    assert_exhausted();
    assert!(matches!(setup.run_pass().await, SetupOutcome::Recorded(_)));
    assert_exhausted();
    use_login(
        StepCredentialRequest {
            retrying_credential_wait: true,
            ..request.clone()
        },
        None,
    );
    assert_exhausted();
    fixture.install_sign_in(2);
    assert!(matches!(setup.run_pass().await, SetupOutcome::Recorded(_)));
    assert!(resolver.probe(requirement).unwrap());
    assert!(resolver.probe_repair(requirement, &failed).unwrap());
    let next = use_login(
        request.clone(),
        Some(HarnessLoginOutcome::Exhausted { resets_at: Some(1) }),
    );
    assert_ne!(next, failed.identity);
    assert!(resolver.probe(requirement).unwrap());
    use_login(request.clone(), Some(HarnessLoginOutcome::Refused));
    let blocked = resolver.resolve(request.clone()).unwrap();
    assert_eq!(
        blocked.outcomes[&provider],
        StepCredentialOutcome::unmet(CredentialWaitReason::Refused)
    );
    assert!(blocked.environment.is_empty());
    assert!(blocked.leases.is_empty());
    use_login(
        StepCredentialRequest {
            retrying_credential_wait: true,
            ..request.clone()
        },
        None,
    );
    assert!(matches!(setup.run_pass().await, SetupOutcome::Recorded(_)));
    assert!(!resolver.probe(requirement).unwrap());
    fixture.install_sign_in(3);
    assert!(matches!(setup.run_pass().await, SetupOutcome::Recorded(_)));
    assert!(resolver.probe(requirement).unwrap());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unidentified_credential_is_repaired_by_a_sign_in_but_not_host_fallback() {
    use crate::agent_login::setup::SetupOutcome;
    use useful_execution::CLAUDE_CODE_LOGIN_VARIABLE;

    let fixture = Fixture::with_sign_ins(&[]);
    fixture.list(&[]);
    let admission = admit_sign_in_fixture(&fixture, None);
    let directory = LoginDirectory::beside(&fixture.state_path());
    let resolver_for = |process| {
        StepResolver::new(
            &process,
            Some(&directory),
            &AdmittedMode::Unnamed,
            &admission.tokens,
            Vec::new(),
        )
        .unwrap()
    };
    let resolver = resolver_for(EnvironmentSnapshot::default());
    let host = resolver_for(EnvironmentSnapshot::new([(
        CLAUDE_CODE_LOGIN_VARIABLE,
        "/host/claude",
    )]));
    let mut request = request("agent", CLAUDE_CODE, IntegrationAs::Any);
    request.requirements[0].declared = false;
    let initial = resolver.resolve(request.clone()).unwrap();
    assert!(initial.leases.is_empty());
    assert!(initial.environment.is_empty());
    let identity = initial.identities[&CLAUDE_CODE].clone();
    assert_eq!(identity, StepCredentialIdentity::Unidentified);
    let failed = FailedStepCredential {
        identity,
        failed_at: "2026-12-01T12:00:00Z".into(),
    };
    let requirement = &request.requirements[0];
    assert!(!resolver.probe_repair(requirement, &failed).unwrap());
    assert!(host.probe(requirement).unwrap());
    assert!(!host.probe_repair(requirement, &failed).unwrap());

    let mut with_secret = request.clone();
    with_secret
        .secrets
        .push((CLAUDE_CODE_LOGIN_VARIABLE.into(), IntegrationAs::Any));
    fixture.cloud.answer_secret(
        CLAUDE_CODE_LOGIN_VARIABLE,
        IntegrationAs::Any,
        Ok((IssuedTokenSide::Member, 1)),
    );
    let replaced = host.resolve(with_secret).unwrap();
    assert_eq!(
        replaced.secret_outcomes[CLAUDE_CODE_LOGIN_VARIABLE],
        StepCredentialOutcome::Met
    );
    assert!(!replaced.identities.contains_key(&CLAUDE_CODE));

    fixture.install_sign_in(1);
    let setup = resolver.tokens.upgrade().unwrap().setup.upgrade().unwrap();
    assert!(matches!(setup.run_pass().await, SetupOutcome::Recorded(_)));
    assert!(resolver.probe_repair(requirement, &failed).unwrap());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_exhausted_sign_in_gives_way_to_the_organizations_key() {
    assert_sign_in_gives_way_to_the_organizations_key(HarnessLoginOutcome::Exhausted {
        resets_at: None,
    });
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_sign_in_gives_way_to_the_organizations_key() {
    assert_sign_in_gives_way_to_the_organizations_key(HarnessLoginOutcome::Refused);
}

fn assert_sign_in_gives_way_to_the_organizations_key(outcome: HarnessLoginOutcome) {
    let fixture = Fixture::with_sign_ins(&[]);
    fixture.list(&[]);
    fixture.install_sign_in(1);
    let anthropic = GrantProvider::token_service("anthropic").unwrap();
    for side in [IntegrationAs::Member, IntegrationAs::Org] {
        fixture
            .cloud
            .answer_grant_token_at(anthropic.clone(), side, UNAUTHORIZED);
    }
    let admission = admit_sign_in_fixture(&fixture, Some(CredentialMode::Cloud));
    let offer = offer_with_grant_tokens(
        &EnvironmentSnapshot::default(),
        Some(&LoginDirectory::beside(&fixture.state_path())),
        Some(&admission.tokens),
        Vec::new(),
        Some(CredentialMode::Cloud),
    );
    let resolver = offer.commands.step_resolver().unwrap();
    let sign_in = resolver
        .resolve(request("sign-in", CLAUDE_CODE, IntegrationAs::Any))
        .unwrap();
    assert!(
        sign_in
            .environment
            .contains_key(OsStr::new(CLAUDE_CODE_LOGIN_VARIABLE))
    );
    assert_eq!(sign_in.leases.len(), 1);
    // The wait of the run whose own step failed on the sign-in records it.
    let failed = FailedStepCredential {
        identity: sign_in.identities[&CLAUDE_CODE].clone(),
        failed_at: "2026-12-01T12:00:00Z".into(),
    };
    resolver
        .release(sign_in.leases.into_iter().next().unwrap(), Some(outcome))
        .unwrap();

    let request = request("fallback", CLAUDE_CODE, IntegrationAs::Any);
    let requirement = &request.requirements[0];
    assert!(!resolver.probe(requirement).unwrap());
    assert!(!resolver.probe_repair(requirement, &failed).unwrap());
    fixture.cloud.answer_grant_token_at(
        anthropic.clone(),
        IntegrationAs::Org,
        FakeGrantToken::IssueIntegrationToken(2),
    );
    assert!(resolver.probe(requirement).unwrap());
    assert!(resolver.probe_repair(requirement, &failed).unwrap());

    let fallback = resolver.resolve(request).unwrap();
    assert_eq!(fallback.outcomes[&CLAUDE_CODE], StepCredentialOutcome::Met);
    assert_eq!(
        fallback.environment,
        [(
            CLAUDE_CODE_API_KEY_VARIABLE.into(),
            fake_grant_token(anthropic, 2).into(),
        )]
        .into()
    );
    assert!(fallback.leases.is_empty());

    let tokens = resolver.tokens.upgrade().unwrap();
    let picks = tokens.picks.snapshot();
    let [sign_in, fallback] = picks.as_slice() else {
        panic!("expected the sign-in pick and one change, got {picks:?}");
    };
    assert!(matches!(
        sign_in.source,
        CredentialPickSource::Credential { .. }
    ));
    assert_eq!(fallback.step.as_deref(), Some("fallback"));
    assert!(matches!(
        fallback.source,
        CredentialPickSource::Token { .. }
    ));
    assert_eq!(
        fallback.reason,
        Some(CredentialPickReason::Refused(
            GrantTokenRefusal::NeedsAttention
        ))
    );
}

#[test]
fn claude_code_without_a_member_can_wait_only_for_other_sides() {
    let missing = StepCredentialOutcome::Unmet {
        reason: CredentialWaitReason::Missing,
        resets_at: None,
        no_member: true,
    };
    for (mode, side, expected) in [
        (
            Some(CredentialMode::Cloud),
            IntegrationAs::Member,
            StepCredentialOutcome::Unavailable,
        ),
        (Some(CredentialMode::Cloud), IntegrationAs::Any, missing),
        (None, IntegrationAs::Any, missing),
    ] {
        let fixture = Fixture::new();
        fixture.list(&[]);
        fixture.cloud.answer_assignment_has_no_member();
        let admission = fixture.admit_in(mode, ASSIGNMENT);
        let directory = LoginDirectory::beside(&fixture.state_path());
        let offer = offer_with_grant_tokens(
            &EnvironmentSnapshot::default(),
            Some(&directory),
            Some(&admission.tokens),
            Vec::new(),
            mode,
        );
        let answer = offer
            .commands
            .step_resolver()
            .unwrap()
            .resolve(request("agent", CLAUDE_CODE, side))
            .unwrap();
        assert_eq!(answer.outcomes, [(CLAUDE_CODE, expected)].into());
        assert!(answer.environment.is_empty());
    }
}

#[test]
fn claude_code_without_a_key_route_or_an_installed_login_is_missing() {
    let fixture = Fixture::new();
    fixture.list(&[]);
    let admission = fixture.admit(ASSIGNMENT);
    let offer = offer_with_grant_tokens(
        &EnvironmentSnapshot::default(),
        Some(&LoginDirectory::beside(&fixture.state_path())),
        Some(&admission.tokens),
        Vec::new(),
        None,
    );
    let resolver = offer.commands.step_resolver().unwrap();
    let provider = IntegrationProvider::ClaudeCode;
    let mut requirement = request("agent", provider, IntegrationAs::Any);
    requirement.requirements[0].names = vec![CLAUDE_CODE_LOGIN_VARIABLE.to_owned()];
    let answer = resolver.resolve(requirement).unwrap();
    assert_eq!(
        answer.outcomes[&provider],
        StepCredentialOutcome::unmet(CredentialWaitReason::Missing)
    );
    assert!(answer.environment.is_empty());
    assert!(fixture.cloud.grant_requests().is_empty());
}

#[test]
fn a_declared_key_waits_for_a_usable_answer_or_refusal() {
    let fixture = Fixture::new();
    fixture.list(&[]);
    let admission = fixture.admit(ASSIGNMENT);
    let directory = LoginDirectory::beside(&fixture.state_path());
    let offer = offer_with_grant_tokens(
        &EnvironmentSnapshot::default(),
        Some(&directory),
        Some(&admission.tokens),
        Vec::new(),
        None,
    );
    let resolver = offer.commands.step_resolver().unwrap();
    let provider = IntegrationProvider::Codex;
    let openai = GrantProvider::token_service("openai").unwrap();
    let resolve = |cloud_answer, expected| {
        fixture
            .cloud
            .answer_grant_token_at(openai.clone(), IntegrationAs::Org, cloud_answer);
        let answer = resolver
            .resolve(request("agent", provider, IntegrationAs::Org))
            .unwrap();
        assert_eq!(answer.outcomes, [(provider, expected)].into());
        assert!(answer.environment.is_empty());
    };
    resolve(
        UNAUTHORIZED,
        StepCredentialOutcome::unmet(CredentialWaitReason::Missing),
    );
    resolve(
        needs_attention(CredentialReason::Refused),
        StepCredentialOutcome::unmet(CredentialWaitReason::Refused),
    );
    resolve(
        needs_attention(CredentialReason::Exhausted),
        StepCredentialOutcome::unmet(CredentialWaitReason::Exhausted),
    );

    let step_credentials = directory
        .assignment(ASSIGNMENT)
        .unwrap()
        .join("step-credentials");
    fs::create_dir_all(step_credentials.parent().unwrap()).unwrap();
    fs::write(&step_credentials, []).unwrap();
    let issued = FakeGrantToken::IssueIntegrationToken(1);
    resolve(issued, StepCredentialOutcome::Unanswered);

    fs::remove_file(&step_credentials).unwrap();
    let slot = step_credentials.join("org");
    fs::create_dir_all(&slot).unwrap();
    fs::write(slot.join("openai-org.codex"), []).unwrap();
    resolve(issued, StepCredentialOutcome::Unanswered);
}

#[tokio::test]
async fn unavailable_cloud_preserves_a_held_token_and_only_unnamed_mode_falls_back() {
    let fixture = Fixture::new();
    list_github(&fixture);
    installation(&fixture, 1);
    fixture.cloud.answer_grant_token_at(
        GITHUB,
        IntegrationAs::Member,
        needs_attention(CredentialReason::Expired),
    );
    let admitted = fixture.admit(ASSIGNMENT);
    let process = EnvironmentSnapshot::new([("GH_TOKEN", "service-github")]);
    let offer = offer_with_grant_tokens(&process, None, Some(&admitted.tokens), Vec::new(), None);
    let resolver = offer.commands.step_resolver().unwrap();

    for side in [IntegrationAs::Member, IntegrationAs::Org] {
        fixture.cloud.answer_grant_token_at(GITHUB, side, NO_ANSWER);
    }
    let before = fixture.cloud.grant_requests().len();
    let retry = resolver
        .resolve(request(
            "retry",
            IntegrationProvider::Github,
            IntegrationAs::Any,
        ))
        .unwrap();
    token_file(&retry.environment, 1);
    assert_eq!(
        retry.outcomes[&IntegrationProvider::Github],
        StepCredentialOutcome::Met
    );
    assert_eq!(asked_since(&fixture, before), [IntegrationAs::Member]);
    drop(admitted);

    for (mode, expected, outcome) in [
        (
            None,
            Some(OsStr::new("service-github")),
            StepCredentialOutcome::Met,
        ),
        (
            Some(CredentialMode::Cloud),
            None,
            StepCredentialOutcome::unmet(CredentialWaitReason::Missing),
        ),
    ] {
        let fixture = Fixture::new();
        list_github(&fixture);
        fixture
            .cloud
            .answer_grant_token_at(GITHUB, IntegrationAs::Member, NO_ANSWER);
        let mut admitted = fixture.admit_in(mode, ASSIGNMENT);
        let (sleeper, mut waits) = controlled_sleeper();
        admitted.tokens.keep_current(sleeper);
        let offer =
            offer_with_grant_tokens(&process, None, Some(&admitted.tokens), Vec::new(), mode);
        let resolver = offer.commands.step_resolver().unwrap();
        let mut resolving = tokio::task::spawn_blocking(move || {
            resolver.resolve(request(
                "no-token",
                IntegrationProvider::Github,
                IntegrationAs::Any,
            ))
        });
        let waiting = with_watchdog(async {
            tokio::select! {
                early = &mut resolving => panic!("resolved before Cloud answered: {early:?}"),
                waiting = waits.recv() => waiting.unwrap().1,
            }
        })
        .await
        .unwrap();
        for side in [IntegrationAs::Member, IntegrationAs::Org] {
            fixture
                .cloud
                .answer_grant_token_at(GITHUB, side, UNAUTHORIZED);
        }
        waiting.release();
        let resolved = with_watchdog(resolving).await.unwrap().unwrap().unwrap();
        assert_eq!(
            resolved
                .environment
                .get(OsStr::new("GH_TOKEN"))
                .map(OsString::as_os_str),
            expected
        );
        assert_eq!(resolved.outcomes[&IntegrationProvider::Github], outcome);
        assert!(
            !resolved
                .environment
                .contains_key(OsStr::new("GH_TOKEN_FILE"))
        );
    }
}

#[tokio::test]
async fn a_step_with_no_held_token_waits_for_cloud_to_answer() {
    let fixture = Fixture::new();
    list_github(&fixture);
    fixture.cloud.answer_grant_token(GITHUB, UNAUTHORIZED);
    let mut admitted = fixture.admit(ASSIGNMENT);
    let (sleeper, mut waits) = controlled_sleeper();
    admitted.tokens.keep_current(sleeper);
    let cloud_waits = CloudWaits::default();
    admitted.tokens.observe_cloud_waits(cloud_waits.clone());
    let process = EnvironmentSnapshot::new([] as [(&str, &str); 0]);
    let offer = offer_with_grant_tokens(&process, None, Some(&admitted.tokens), Vec::new(), None);
    let resolver = offer.commands.step_resolver().unwrap();

    let before = fixture.cloud.grant_requests().len();
    let refused = resolver
        .resolve(request(
            "refused",
            IntegrationProvider::Github,
            IntegrationAs::Member,
        ))
        .unwrap();
    assert!(!refused.environment.contains_key(OsStr::new("GH_TOKEN")));
    assert!(
        !refused
            .environment
            .contains_key(OsStr::new("GH_TOKEN_FILE"))
    );
    assert_eq!(asked_since(&fixture, before), [IntegrationAs::Member]);

    let before = fixture.cloud.grant_requests().len();
    fixture.cloud.answer_grant_token(GITHUB, NO_ANSWER);
    let mut resolving = tokio::task::spawn_blocking(move || {
        resolver.resolve(request(
            "retry",
            IntegrationProvider::Github,
            IntegrationAs::Member,
        ))
    });
    for attempts in 1..=2 {
        let waiting = with_watchdog(async {
            tokio::select! {
                early = &mut resolving => panic!("resolved before Cloud answered: {early:?}"),
                waiting = waits.recv() => waiting.unwrap().1,
            }
        })
        .await
        .unwrap();
        assert_eq!(
            asked_since(&fixture, before),
            vec![IntegrationAs::Member; attempts]
        );
        assert_eq!(
            cloud_waits.read().unwrap().steps,
            [OverviewCloudWaitStep {
                workflow_path: WORKFLOW.to_owned(),
                step: "retry".to_owned(),
            }]
        );
        if attempts == 2 {
            fixture
                .cloud
                .answer_grant_token(GITHUB, FakeGrantToken::Issue(1));
        }
        waiting.release();
    }
    let resolved = with_watchdog(resolving).await.unwrap().unwrap().unwrap();
    token_file(&resolved.environment, 1);
    assert_eq!(asked_since(&fixture, before), [IntegrationAs::Member; 3]);
    assert!(cloud_waits.read().is_none());
}

#[tokio::test]
async fn stopping_or_ending_the_hold_cancels_a_waiting_step_credential_request() {
    for end_hold in [false, true] {
        let fixture = Fixture::new();
        list_github(&fixture);
        fixture.cloud.answer_grant_token(GITHUB, NO_ANSWER);
        let mut admitted = fixture.admit(ASSIGNMENT);
        let (sleeper, mut waits) = controlled_sleeper();
        admitted.tokens.keep_current(sleeper);
        let process = EnvironmentSnapshot::new([] as [(&str, &str); 0]);
        let offer =
            offer_with_grant_tokens(&process, None, Some(&admitted.tokens), Vec::new(), None);
        let resolver = offer.commands.step_resolver().unwrap();
        let before = fixture.cloud.grant_requests().len();
        let mut resolving = tokio::task::spawn_blocking(move || {
            resolver.resolve(request(
                "ending",
                IntegrationProvider::Github,
                IntegrationAs::Member,
            ))
        });
        let _waiting = with_watchdog(async {
            tokio::select! {
                early = &mut resolving => panic!("resolved before Cloud answered: {early:?}"),
                waiting = waits.recv() => waiting.unwrap().1,
            }
        })
        .await
        .unwrap();
        if end_hold {
            drop(admitted);
        } else {
            admitted.tokens.stop_waiting();
        }
        let result = with_watchdog(resolving).await.unwrap().unwrap();
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::NotConnected);
        assert_eq!(asked_since(&fixture, before), [IntegrationAs::Member]);
    }
}

#[test]
fn forwarding_only_the_claude_code_key_does_not_offer_the_runners_sign_in() {
    let fixture = Fixture::new();
    fixture.list(&[]);
    fixture.cloud.answer_grant_token_at(
        GrantProvider::token_service("anthropic").unwrap(),
        IntegrationAs::Member,
        FakeGrantToken::IssueIntegrationToken(1),
    );
    let admitted = fixture.admit(ASSIGNMENT);
    let process = EnvironmentSnapshot::new([
        ("ANTHROPIC_API_KEY", "service-anthropic-key"),
        ("CLAUDE_CODE_OAUTH_TOKEN", "service-claude-sign-in"),
    ]);
    let legacy_token = "sk-ant-oat01-runners-test-token";
    let directory = LoginDirectory::beside(&fixture.state_path());
    directory::ensure_private_directory(directory.path()).unwrap();
    directory::write_file(
        &directory.path().join("claude-code.token"),
        legacy_token.as_bytes(),
        ".test-token",
    )
    .unwrap();
    let offer = offer_with_grant_tokens(
        &process,
        Some(&directory),
        Some(&admitted.tokens),
        Vec::new(),
        None,
    );
    assert_eq!(
        offer
            .environment
            .variable(OsStr::new("CLAUDE_CODE_OAUTH_TOKEN")),
        Some(OsStr::new("service-claude-sign-in")),
    );
    let resolver = offer.commands.step_resolver().unwrap();

    let resolved = resolver
        .resolve(StepCredentialRequest {
            workflow_path: WORKFLOW.to_owned(),
            step: "key-only".to_owned(),
            secrets: Vec::new(),
            requirements: vec![StepCredentialRequirement {
                provider: IntegrationProvider::ClaudeCode,
                side: IntegrationAs::Any,
                declared: false,
                names: vec!["ANTHROPIC_API_KEY".to_owned()],
            }],
            withheld: Vec::new(),
            retrying_credential_wait: false,
            agent: None,
        })
        .unwrap()
        .environment;
    assert_eq!(
        resolved,
        [("ANTHROPIC_API_KEY".into(), "service-anthropic-key".into())].into()
    );
    assert!(fixture.cloud.grant_requests().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn claude_code_any_and_member_prefer_the_sign_in_but_org_uses_its_key() {
    let fixture = Fixture::with_sign_ins(&[]);
    fixture.list(&[]);
    let anthropic = GrantProvider::token_service("anthropic").unwrap();
    for (side, version) in [(IntegrationAs::Member, 1), (IntegrationAs::Org, 2)] {
        fixture.cloud.answer_grant_token_at(
            anthropic.clone(),
            side,
            FakeGrantToken::IssueIntegrationToken(version),
        );
    }
    let admitted = fixture.admit(ASSIGNMENT);
    let process = EnvironmentSnapshot::new([("ANTHROPIC_API_KEY", "host-key")]);
    let sign_in = fixture.install_sign_in(1);
    let directory = LoginDirectory::beside(&fixture.state_path());
    let offer = offer_with_grant_tokens(
        &process,
        Some(&directory),
        Some(&admitted.tokens),
        Vec::new(),
        None,
    );
    let resolver = offer.commands.step_resolver().unwrap();

    for side in [IntegrationAs::Any, IntegrationAs::Member] {
        assert_eq!(
            resolver
                .resolve(request("native", CLAUDE_CODE, side))
                .unwrap()
                .environment,
            [(
                CLAUDE_CODE_LOGIN_VARIABLE.into(),
                sign_in.as_os_str().to_owned()
            )]
            .into()
        );
    }
    assert!(fixture.cloud.grant_requests().is_empty());
    assert!(!resolver.observe(observation("native", None, HarnessLoginOutcome::Refused)));
    assert!(fixture.cloud.token_failure_reports().is_empty());

    assert_eq!(
        resolver
            .resolve(request("org", CLAUDE_CODE, IntegrationAs::Org))
            .unwrap()
            .environment,
        [(
            "ANTHROPIC_API_KEY".into(),
            fake_grant_token(anthropic.clone(), 2).into(),
        )]
        .into()
    );
    let requests = fixture.cloud.grant_requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].provider, anthropic);
    assert_eq!(requests[0].side, IntegrationAs::Org);
}

#[test]
fn claude_code_any_uses_the_member_key_before_the_org_key_and_records_the_source() {
    const MEMBER_KEY: &str = "itk_01k0z6r1w8f4jy2m7q9v3x5abd";
    const ORG_KEY: &str = "itk_01k0z6r1w8f4jy2m7q9v3x5abe";

    for (member_answer, version, picked_side, picked_id) in [
        (
            FakeGrantToken::IssueFrom(MEMBER_KEY, 1),
            1,
            IssuedTokenSide::Member,
            MEMBER_KEY,
        ),
        (UNAUTHORIZED, 2, IssuedTokenSide::Org, ORG_KEY),
    ] {
        let fixture = Fixture::new();
        fixture.list(&[]);
        let anthropic = GrantProvider::token_service("anthropic").unwrap();
        fixture.cloud.answer_grant_token_at(
            anthropic.clone(),
            IntegrationAs::Member,
            member_answer,
        );
        fixture.cloud.answer_grant_token_at(
            anthropic.clone(),
            IntegrationAs::Org,
            FakeGrantToken::IssueFrom(ORG_KEY, 2),
        );
        let admitted = fixture.admit(ASSIGNMENT);
        assert!(fixture.cloud.grant_requests().is_empty());
        let process = EnvironmentSnapshot::new([
            ("ANTHROPIC_API_KEY", "host-key"),
            (CLAUDE_CODE_OAUTH_TOKEN_VARIABLE, "host-sign-in"),
        ]);
        let offer =
            offer_with_grant_tokens(&process, None, Some(&admitted.tokens), Vec::new(), None);
        let resolver = offer.commands.step_resolver().unwrap();

        assert_eq!(
            resolver
                .resolve(request("any", CLAUDE_CODE, IntegrationAs::Any))
                .unwrap()
                .environment,
            [(
                "ANTHROPIC_API_KEY".into(),
                fake_grant_token(anthropic.clone(), version).into(),
            )]
            .into()
        );
        let requests = fixture.cloud.grant_requests();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].provider, anthropic);
        assert_eq!(requests[0].side, IntegrationAs::Any);
        let tokens = admitted.tokens.step_tokens().unwrap().upgrade().unwrap();
        let history = tokens
            .picks
            .history(WORKFLOW, CredentialKey::Integration(CLAUDE_CODE));
        assert_eq!(
            history.lock().unwrap().as_ref().unwrap().last,
            Some(StepCredentialPick {
                source: CredentialPickSource::Token {
                    credential_id: picked_id.to_owned(),
                },
                side: Some(picked_side),
                replaced_integration: None,
            })
        );
    }
}

#[test]
fn sc_agentcred_3_a_refused_member_key_gives_way_to_the_organization_key() {
    const MEMBER_KEY: &str = "itk_01k0z6r1w8f4jy2m7q9v3x5abd";
    const ORG_KEY: &str = "itk_01k0z6r1w8f4jy2m7q9v3x5abe";
    let fixture = Fixture::new();
    fixture.list(&[]);
    let anthropic = GrantProvider::token_service("anthropic").unwrap();
    fixture.cloud.answer_grant_token_at(
        anthropic.clone(),
        IntegrationAs::Member,
        FakeGrantToken::IssueFrom(MEMBER_KEY, 3),
    );
    fixture.cloud.answer_grant_token_at(
        anthropic.clone(),
        IntegrationAs::Org,
        FakeGrantToken::IssueFrom(ORG_KEY, 2),
    );
    fixture.cloud.answer_token_failure(Ok(()));
    let admitted = fixture.admit(ASSIGNMENT);
    let process = EnvironmentSnapshot::new(std::iter::empty::<(&str, &str)>());
    let offer = offer_with_grant_tokens(&process, None, Some(&admitted.tokens), Vec::new(), None);
    let resolver = offer.commands.step_resolver().unwrap();

    let first = resolver
        .resolve(request("first", CLAUDE_CODE, IntegrationAs::Any))
        .unwrap();
    assert_eq!(
        first.environment[OsStr::new(CLAUDE_CODE_API_KEY_VARIABLE)],
        OsStr::new(&fake_grant_token(anthropic.clone(), 3))
    );
    let parallel = resolver
        .resolve(request("first", CLAUDE_CODE, IntegrationAs::Org))
        .unwrap()
        .environment;
    assert_eq!(
        parallel[OsStr::new(CLAUDE_CODE_API_KEY_VARIABLE)],
        OsStr::new(&fake_grant_token(anthropic.clone(), 2))
    );
    assert!(resolver.observe(observation(
        "first",
        first.identities.get(&CLAUDE_CODE),
        HarnessLoginOutcome::Refused,
    )));
    let reports = fixture.cloud.token_failure_reports();
    assert_eq!(reports.len(), 1);
    assert_eq!(reports[0].assignment_id, ASSIGNMENT);
    assert_eq!(reports[0].token_id, MEMBER_KEY);
    assert_eq!(reports[0].version, 3);
    assert_eq!(reports[0].outcome, TokenFailureOutcome::Refused);

    fixture.cloud.answer_grant_token_at(
        anthropic.clone(),
        IntegrationAs::Member,
        needs_attention(CredentialReason::Refused),
    );
    let next = resolver
        .resolve(request("next", CLAUDE_CODE, IntegrationAs::Any))
        .unwrap();
    assert_eq!(
        next.environment[OsStr::new(CLAUDE_CODE_API_KEY_VARIABLE)],
        OsStr::new(&fake_grant_token(anthropic.clone(), 2))
    );
    let requests = fixture.cloud.grant_requests();
    assert_eq!(requests.len(), 3);
    assert_eq!(requests[2].provider, anthropic);
    assert_eq!(requests[2].side, IntegrationAs::Any);
    let tokens = admitted.tokens.step_tokens().unwrap().upgrade().unwrap();
    let picks = tokens.picks.snapshot();
    assert_eq!(picks.len(), 2);
    assert_eq!(picks[1].step.as_deref(), Some("next"));
    assert_eq!(
        picks[1].source,
        CredentialPickSource::Token {
            credential_id: ORG_KEY.to_owned(),
        }
    );
    assert_eq!(
        picks[1].reason,
        Some(CredentialPickReason::Refused(
            GrantTokenRefusal::NeedsAttention
        ))
    );

    let next_key = next.identities.get(&CLAUDE_CODE);
    assert!(resolver.observe(observation("next", next_key, HarnessLoginOutcome::Accepted)));
    assert_eq!(fixture.cloud.token_failure_reports().len(), 1);
    let resets_at = Some(1_794_500_000);
    assert!(resolver.observe(observation(
        "next",
        next_key,
        HarnessLoginOutcome::Exhausted { resets_at },
    )));
    let reports = fixture.cloud.token_failure_reports();
    assert_eq!(reports.len(), 2);
    assert_eq!(reports[1].token_id, ORG_KEY);
    assert_eq!(reports[1].version, 2);
    assert_eq!(
        reports[1].outcome,
        TokenFailureOutcome::Exhausted { resets_at }
    );

    fixture.cloud.answer_grant_token_at(
        anthropic,
        IntegrationAs::Org,
        needs_attention(CredentialReason::Exhausted),
    );
    let org_after_limit = resolver
        .resolve(request("org-after-limit", CLAUDE_CODE, IntegrationAs::Org))
        .unwrap()
        .environment;
    assert!(org_after_limit.is_empty());
    let requests = fixture.cloud.grant_requests();
    assert_eq!(requests.len(), 4);
    assert_eq!(requests[3].side, IntegrationAs::Org);
}

#[test]
fn a_report_cloud_did_not_record_preserves_the_held_key() {
    for failure in [
        TokenFailureReportFailure::NoRoute,
        TokenFailureReportFailure::Refused(TokenFailureRefusal::CredentialUnknown),
        TokenFailureReportFailure::Refused(TokenFailureRefusal::AssignmentNotCurrent),
        TokenFailureReportFailure::Cloud(CloudFailure::Transport),
    ] {
        let fixture = Fixture::new();
        fixture.list(&[]);
        let anthropic = GrantProvider::token_service("anthropic").unwrap();
        fixture.cloud.answer_grant_token_at(
            anthropic.clone(),
            IntegrationAs::Member,
            FakeGrantToken::IssueIntegrationToken(3),
        );
        fixture.cloud.answer_token_failure(Err(failure));
        let admitted = fixture.admit(ASSIGNMENT);
        let process = EnvironmentSnapshot::new(std::iter::empty::<(&str, &str)>());
        let offer =
            offer_with_grant_tokens(&process, None, Some(&admitted.tokens), Vec::new(), None);
        let resolver = offer.commands.step_resolver().unwrap();

        let before = resolver
            .resolve(request("first", CLAUDE_CODE, IntegrationAs::Any))
            .unwrap();
        assert!(resolver.observe(observation(
            "first",
            before.identities.get(&CLAUDE_CODE),
            HarnessLoginOutcome::Refused,
        )));
        assert_eq!(fixture.cloud.token_failure_reports().len(), 1);
        fixture.cloud.answer_grant_token_at(
            anthropic,
            IntegrationAs::Member,
            needs_attention(CredentialReason::Refused),
        );
        let after = resolver
            .resolve(request("next", CLAUDE_CODE, IntegrationAs::Any))
            .unwrap()
            .environment;
        assert_eq!(after, before.environment, "{failure:?}");
        assert_eq!(fixture.cloud.grant_requests().len(), 1, "{failure:?}");
    }
}

fn observation(
    step: &str,
    identity: Option<&StepCredentialIdentity>,
    outcome: HarnessLoginOutcome,
) -> StepCredentialObservation {
    StepCredentialObservation {
        workflow_path: WORKFLOW.to_owned(),
        step: step.to_owned(),
        provider: CLAUDE_CODE,
        identity: identity.cloned(),
        outcome,
    }
}

#[test]
fn claude_code_falls_back_to_the_hosts_key_or_sign_in_only_with_no_mode() {
    for (mode, host_key, host_token, expected) in [
        (
            None,
            Some("host-key"),
            Some("host-sign-in"),
            Some(("ANTHROPIC_API_KEY", "host-key")),
        ),
        (
            None,
            Some(""),
            Some("host-sign-in"),
            Some((CLAUDE_CODE_OAUTH_TOKEN_VARIABLE, "host-sign-in")),
        ),
        (
            None,
            None,
            Some("host-sign-in"),
            Some((CLAUDE_CODE_OAUTH_TOKEN_VARIABLE, "host-sign-in")),
        ),
        (None, None, None, Some((BEDROCK_SELECTOR, "1"))),
        (Some(CredentialMode::Cloud), Some("host-key"), None, None),
        (Some(CredentialMode::Cloud), None, None, None),
    ] {
        let fixture = Fixture::new();
        fixture.list(&[]);
        let anthropic = GrantProvider::token_service("anthropic").unwrap();
        for side in [IntegrationAs::Member, IntegrationAs::Org] {
            fixture
                .cloud
                .answer_grant_token_at(anthropic.clone(), side, UNAUTHORIZED);
        }
        let admitted = fixture.admit_in(mode, ASSIGNMENT);
        let process = EnvironmentSnapshot::new(
            [(BEDROCK_SELECTOR, "1")]
                .into_iter()
                .chain(host_token.map(|token| (CLAUDE_CODE_OAUTH_TOKEN_VARIABLE, token)))
                .chain(host_key.map(|key| ("ANTHROPIC_API_KEY", key))),
        );
        let offer =
            offer_with_grant_tokens(&process, None, Some(&admitted.tokens), Vec::new(), mode);
        let resolver = offer.commands.step_resolver().unwrap();

        assert_eq!(
            resolver
                .resolve(request("fallback", CLAUDE_CODE, IntegrationAs::Any))
                .unwrap()
                .environment,
            expected
                .map(|(name, value)| (name.into(), value.into()))
                .into_iter()
                .collect::<StepCredentialEnvironment>()
        );
        assert!(!resolver.observe(observation("fallback", None, HarnessLoginOutcome::Refused)));
        assert!(fixture.cloud.token_failure_reports().is_empty());

        let mut forwarded = request("forwarded", CLAUDE_CODE, IntegrationAs::Any);
        forwarded.requirements[0].declared = false;
        forwarded.requirements[0].names = vec![BEDROCK_SELECTOR.to_owned()];
        let resolved = resolver.resolve(forwarded).unwrap().environment;
        assert_eq!(
            resolved,
            expected
                .filter(|(name, _)| *name == BEDROCK_SELECTOR)
                .map(|(name, value)| (name.into(), value.into()))
                .into_iter()
                .collect::<StepCredentialEnvironment>()
        );
    }
}

const BEDROCK_SELECTOR: &str = "CLAUDE_CODE_USE_BEDROCK";
const BEDROCK_ID: &str = "hcd_01k0z6r1w8f4jy2m7q9v3x5abc";

#[test]
fn a_failed_host_declaration_holds_until_a_later_check_accepts_it() {
    use crate::agent_login::readiness::{LastUse, ReadinessDocument};

    let variables = [(BEDROCK_SELECTOR, "1")];
    let fixture = Fixture::serving(&variables);
    fixture.list(&[]);
    declare_bedrock(&fixture);
    let mode = Some(CredentialMode::Cloud);
    let admitted = fixture.admit_in(mode, ASSIGNMENT);
    let process = EnvironmentSnapshot::new(variables);
    let directory = LoginDirectory::beside(&fixture.state_path());
    let path = readiness_path(&fixture.state_path());
    let mut readiness = ReadinessDocument::load(&path).unwrap().unwrap();
    let offer = offer_with_grant_tokens(
        &process,
        Some(&directory),
        Some(&admitted.tokens),
        admitted.grants.unwrap().declarations,
        mode,
    );
    let resolver = offer.commands.step_resolver().unwrap();
    let request = request("claude", CLAUDE_CODE, IntegrationAs::Any);
    let requirement = &request.requirements[0];
    let answer = resolver.resolve(request.clone()).unwrap();
    let identity = answer.identities[&CLAUDE_CODE].clone();
    assert_eq!(
        identity,
        StepCredentialIdentity::HostDeclaration {
            id: BEDROCK_ID.into()
        }
    );
    let failed_at = OffsetDateTime::parse("2026-12-01T12:00:00Z", &Rfc3339).unwrap();
    let failed = FailedStepCredential {
        identity,
        failed_at: failed_at.format(&Rfc3339).unwrap(),
    };

    assert!(resolver.probe(requirement).unwrap());
    assert!(!resolver.probe_repair(requirement, &failed).unwrap());
    let second = time::Duration::seconds(1);
    for (outcome, at, repaired) in [
        (UseOutcome::Accepted, failed_at - second, false),
        (UseOutcome::Refused, failed_at + second, false),
        (UseOutcome::Accepted, failed_at + second, true),
    ] {
        readiness.declarations[0].last_use = Some(LastUse {
            outcome,
            at,
            resets_at: None,
        });
        readiness.write(&path).unwrap();
        assert_eq!(
            resolver.probe_repair(requirement, &failed).unwrap(),
            repaired
        );
    }
    assert_eq!(
        resolver.resolve(request).unwrap().identities[&CLAUDE_CODE],
        failed.identity
    );
}

#[test]
fn a_rate_limited_key_holds_until_the_resolver_would_pick_another_key() {
    const ORG_KEY: &str = "itk_01k0z6r1w8f4jy2m7q9v3x5abe";
    const MEMBER_KEY: &str = "itk_01k0z6r1w8f4jy2m7q9v3x5abd";
    let fixture = Fixture::new();
    fixture.list(&[]);
    let anthropic = GrantProvider::token_service("anthropic").unwrap();
    fixture.cloud.answer_grant_token_at(
        anthropic.clone(),
        IntegrationAs::Org,
        FakeGrantToken::IssueFrom(ORG_KEY, 2),
    );
    let admitted = fixture.admit(ASSIGNMENT);
    let process = EnvironmentSnapshot::default();
    let offer = offer_with_grant_tokens(&process, None, Some(&admitted.tokens), Vec::new(), None);
    let resolver = offer.commands.step_resolver().unwrap();

    let request = request("first", CLAUDE_CODE, IntegrationAs::Any);
    let requirement = &request.requirements[0];
    let answer = resolver.resolve(request.clone()).unwrap();
    let identity = answer.identities[&CLAUDE_CODE].clone();
    assert_eq!(
        identity,
        StepCredentialIdentity::Key {
            id: ORG_KEY.into(),
            version: 2
        }
    );
    // A rate limit records the key on the wait.
    let failed = FailedStepCredential {
        identity,
        failed_at: "2026-12-01T12:00:00Z".into(),
    };
    assert!(resolver.probe(requirement).unwrap());
    assert!(!resolver.probe_repair(requirement, &failed).unwrap());

    fixture.cloud.answer_grant_token_at(
        anthropic,
        IntegrationAs::Member,
        FakeGrantToken::IssueFrom(MEMBER_KEY, 1),
    );
    assert!(resolver.probe_repair(requirement, &failed).unwrap());
    let resumed = resolver.resolve(request).unwrap();
    assert_eq!(
        resumed.identities[&CLAUDE_CODE],
        StepCredentialIdentity::Key {
            id: MEMBER_KEY.into(),
            version: 1
        }
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cloud_claude_passthrough_can_wait_only_for_the_forwarded_sign_in() {
    let variables = [
        (BEDROCK_SELECTOR, "1"),
        (CLAUDE_CODE_API_KEY_VARIABLE, "host-key"),
    ];
    for installed in [false, true] {
        let fixture = Fixture::with_sign_ins(&variables);
        fixture.list(&[]);
        declare_bedrock(&fixture);
        if installed {
            fixture.install_sign_in(1);
        }
        let mode = Some(CredentialMode::Cloud);
        let admitted = admit_sign_in_fixture(&fixture, mode);
        let directory = LoginDirectory::beside(&fixture.state_path());
        let process = EnvironmentSnapshot::new(variables);
        let offer = offer_with_grant_tokens(
            &process,
            Some(&directory),
            Some(&admitted.tokens),
            admitted.grants.unwrap().declarations,
            mode,
        );
        let resolver = offer.commands.step_resolver().unwrap();

        for name in [
            CLAUDE_CODE_API_KEY_VARIABLE,
            CLAUDE_CODE_OAUTH_TOKEN_VARIABLE,
            BEDROCK_SELECTOR,
        ] {
            let mut forwarded = request("forwarded", CLAUDE_CODE, IntegrationAs::Any);
            forwarded.requirements[0].declared = false;
            forwarded.requirements[0].names = vec![name.to_owned()];
            assert!(!resolver.probe(&forwarded.requirements[0]).unwrap());
            let answer = resolver.resolve(forwarded).unwrap();
            assert!(answer.environment.is_empty());
            assert!(answer.outcomes.is_empty(), "forwarded {name}");
        }

        let mut sign_in = request("sign-in", CLAUDE_CODE, IntegrationAs::Any);
        sign_in.requirements[0].declared = false;
        sign_in.requirements[0].names = vec![CLAUDE_CODE_LOGIN_VARIABLE.to_owned()];
        assert_eq!(resolver.probe(&sign_in.requirements[0]).unwrap(), installed);
        let mut answer = resolver.resolve(sign_in).unwrap();
        let expected = if installed {
            StepCredentialOutcome::Met
        } else {
            StepCredentialOutcome::unmet(CredentialWaitReason::Missing)
        };
        assert_eq!(answer.outcomes[&CLAUDE_CODE], expected);
        assert_eq!(
            answer
                .environment
                .contains_key(OsStr::new(CLAUDE_CODE_LOGIN_VARIABLE)),
            installed
        );
        assert!(
            !answer
                .environment
                .contains_key(OsStr::new(BEDROCK_SELECTOR))
        );
        for lease in answer.leases.drain(..) {
            resolver.release(lease, None).unwrap();
        }
        assert!(fixture.cloud.grant_requests().is_empty());
    }
}

fn declare_bedrock(fixture: &Fixture) {
    fixture.cloud.answer_declarations(Ok(vec![HostDeclaration {
        id: BEDROCK_ID.to_owned(),
        cloud_provider: ClaudeCodeCloudProvider::Bedrock,
    }]));
}

#[test]
fn sc_agentcred_4_an_app_run_uses_the_organizations_declared_bedrock_credential() {
    let variables = [
        (BEDROCK_SELECTOR, "1"),
        ("AWS_REGION", "us-west-2"),
        ("CLAUDE_CODE_USE_VERTEX", "1"),
        ("CLOUD_ML_REGION", "us-central1"),
    ];
    for mode in [None, Some(CredentialMode::Cloud)] {
        for side in [
            IntegrationAs::Any,
            IntegrationAs::Org,
            IntegrationAs::Member,
        ] {
            let fixture = Fixture::serving(&variables);
            fixture.list(&[]);
            declare_bedrock(&fixture);
            let admitted = fixture.admit_in(mode, ASSIGNMENT);
            let declarations = admitted.grants.unwrap().declarations;
            assert_eq!(declarations[0].id, BEDROCK_ID);
            let process = EnvironmentSnapshot::new(variables);
            let offer =
                offer_with_grant_tokens(&process, None, Some(&admitted.tokens), declarations, mode);
            let resolver = offer.commands.step_resolver().unwrap();

            let environment = resolver
                .resolve(request("claude", CLAUDE_CODE, side))
                .unwrap()
                .environment;
            let tokens = admitted.tokens.step_tokens().unwrap().upgrade().unwrap();
            let picks = tokens.picks.snapshot();
            let pick = serde_json::to_value(&picks[0]).unwrap();
            if side == IntegrationAs::Member {
                if mode.is_none() {
                    assert_eq!(
                        environment,
                        [("CLAUDE_CODE_USE_VERTEX".into(), "1".into())].into()
                    );
                    assert_eq!(pick["source"], "host");
                } else {
                    assert!(environment.is_empty());
                    assert_eq!(pick["source"], "none");
                }
            } else {
                assert_eq!(
                    environment,
                    [
                        (BEDROCK_SELECTOR.into(), "1".into()),
                        ("AWS_REGION".into(), "us-west-2".into()),
                    ]
                    .into()
                );
                assert_eq!(pick["source"], "declared_host");
                assert_eq!(pick["credentialId"], BEDROCK_ID);
                assert!(pick.get("installationId").is_none());
                let history = tokens
                    .picks
                    .history(WORKFLOW, CredentialKey::Integration(CLAUDE_CODE));
                assert_eq!(
                    history
                        .lock()
                        .unwrap()
                        .as_ref()
                        .unwrap()
                        .last
                        .as_ref()
                        .unwrap()
                        .side,
                    Some(IssuedTokenSide::Org)
                );
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_members_sign_in_takes_precedence_over_a_forwarded_provider_selector() {
    let variables = [(BEDROCK_SELECTOR, "1"), ("AWS_REGION", "us-west-2")];
    let fixture = Fixture::with_sign_ins(&variables);
    fixture.list(&[]);
    declare_bedrock(&fixture);
    let anthropic = GrantProvider::token_service("anthropic").unwrap();
    fixture.cloud.answer_grant_token_at(
        anthropic.clone(),
        IntegrationAs::Org,
        FakeGrantToken::IssueIntegrationToken(2),
    );
    let admitted = fixture.admit(ASSIGNMENT);
    let process = EnvironmentSnapshot::new(variables);
    let sign_in = fixture.install_sign_in(1);
    let directory = LoginDirectory::beside(&fixture.state_path());
    let offer = offer_with_grant_tokens(
        &process,
        Some(&directory),
        Some(&admitted.tokens),
        admitted.grants.unwrap().declarations,
        None,
    );
    let resolver = offer.commands.step_resolver().unwrap();

    assert_eq!(
        resolver
            .resolve(request("native", CLAUDE_CODE, IntegrationAs::Any))
            .unwrap()
            .environment,
        [(CLAUDE_CODE_LOGIN_VARIABLE.into(), sign_in.into_os_string())].into()
    );
    assert!(fixture.cloud.grant_requests().is_empty());
    assert_eq!(
        resolver
            .resolve(request("org", CLAUDE_CODE, IntegrationAs::Org))
            .unwrap()
            .environment,
        [(
            CLAUDE_CODE_API_KEY_VARIABLE.into(),
            fake_grant_token(anthropic, 2).into()
        )]
        .into()
    );
}

#[test]
fn codex_org_uses_a_private_codex_home_that_ends_with_the_assignment() {
    const ORG_KEY: &str = "itk_01k0z6r1w8f4jy2m7q9v3x5abe";

    let fixture = Fixture::new();
    fixture.list(&[]);
    let openai = GrantProvider::token_service("openai").unwrap();
    fixture.cloud.answer_grant_token_at(
        openai.clone(),
        IntegrationAs::Org,
        FakeGrantToken::IssueFrom(ORG_KEY, 1),
    );
    let admitted = fixture.admit(ASSIGNMENT);
    let process = EnvironmentSnapshot::new([
        (CODEX_LOGIN_VARIABLE, "/service/codex"),
        ("OPENAI_API_KEY", "host-key"),
    ]);
    let directory = LoginDirectory::beside(&fixture.state_path());
    let offer = offer_with_grant_tokens(
        &process,
        Some(&directory),
        Some(&admitted.tokens),
        Vec::new(),
        None,
    );
    let resolver = offer.commands.step_resolver().unwrap();

    let environment = resolver
        .resolve(request(
            "org",
            IntegrationProvider::Codex,
            IntegrationAs::Org,
        ))
        .unwrap()
        .environment;
    let home = PathBuf::from(&environment[OsStr::new(CODEX_LOGIN_VARIABLE)]);
    assert!(
        home.starts_with(
            directory
                .assignment(ASSIGNMENT)
                .unwrap()
                .join("step-credentials")
        )
    );
    assert_eq!(environment.len(), 1);
    assert_eq!(
        fs::metadata(&home).unwrap().permissions().mode() & 0o7777,
        0o700
    );
    let auth = home.join("auth.json");
    let config = home.join("config.toml");
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&fs::read(&auth).unwrap()).unwrap(),
        serde_json::json!({ "OPENAI_API_KEY": fake_grant_token(openai, 1) })
    );
    assert_eq!(
        fs::read(&config).unwrap(),
        b"cli_auth_credentials_store = \"file\"\n"
    );
    for file in [auth, config] {
        assert_eq!(
            fs::metadata(file).unwrap().permissions().mode() & 0o7777,
            0o600
        );
    }
    {
        let tokens = admitted.tokens.step_tokens().unwrap().upgrade().unwrap();
        let history = tokens.picks.history(
            WORKFLOW,
            CredentialKey::Integration(IntegrationProvider::Codex),
        );
        assert_eq!(
            history.lock().unwrap().as_ref().unwrap().last,
            Some(StepCredentialPick {
                source: CredentialPickSource::Token {
                    credential_id: ORG_KEY.to_owned(),
                },
                side: Some(IssuedTokenSide::Org),
                replaced_integration: None,
            })
        );
    }

    drop(admitted.tokens);
    assert!(!home.exists());
}

#[test]
fn steps_reuse_the_assignments_private_secret_file() {
    let fixture = Fixture::new();
    fixture.cloud.answer_secret(
        "DEPLOY_KEY",
        IntegrationAs::Any,
        Ok((IssuedTokenSide::Org, 1)),
    );
    let admitted = fixture.admit(ASSIGNMENT);
    let process = EnvironmentSnapshot::new([("DEPLOY_KEY", "host-key")]);
    let offer = offer_with_grant_tokens(&process, None, Some(&admitted.tokens), Vec::new(), None);
    let resolver = offer.commands.step_resolver().unwrap();

    let first = resolver
        .resolve(secret_request("first", &["DEPLOY_KEY"]))
        .unwrap()
        .environment;
    assert_eq!(
        first[OsStr::new("DEPLOY_KEY")],
        OsStr::new(&FakeAgentLoginCloud::secret_value("DEPLOY_KEY", 1))
    );
    let path = PathBuf::from(&first[OsStr::new("DEPLOY_KEY_FILE")]);
    assert!(path.ends_with(format!(
        "assignments/{ASSIGNMENT}/step-secrets/any/DEPLOY_KEY-org.secret"
    )));
    assert_eq!(
        fs::read(&path).unwrap(),
        FakeAgentLoginCloud::secret_value("DEPLOY_KEY", 1).as_bytes()
    );
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let second = resolver
        .resolve(secret_request("second", &["DEPLOY_KEY"]))
        .unwrap()
        .environment;
    assert_eq!(first, second);
    let requests = fixture.cloud.secret_requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].side, IntegrationAs::Any);
    assert_eq!(requests[0].assignment_id, ASSIGNMENT);
    assert_eq!(requests[0].key, "DEPLOY_KEY");
}

#[test]
fn a_secret_replaces_the_provider_pair_only_when_cloud_issues_it() {
    let fixture = Fixture::new();
    list_github(&fixture);
    fixture
        .cloud
        .answer_grant_token(GITHUB, FakeGrantToken::Issue(1));
    let admitted = fixture.admit(ASSIGNMENT);
    let process = EnvironmentSnapshot::new([("GH_TOKEN", "host-token")]);
    let offer = offer_with_grant_tokens(&process, None, Some(&admitted.tokens), Vec::new(), None);
    let resolver = offer.commands.step_resolver().unwrap();
    let require_both = |step| {
        let mut request = request(step, IntegrationProvider::Github, IntegrationAs::Any);
        request
            .secrets
            .push(("GH_TOKEN".to_owned(), IntegrationAs::Any));
        request
    };

    fixture.cloud.answer_secret(
        "GH_TOKEN",
        IntegrationAs::Any,
        Err(SecretFailure::Refused {
            reason: SecretRefusal::Unauthorized,
            no_member: false,
        }),
    );
    let refused = resolver.resolve(require_both("refused")).unwrap();
    let provider_file = token_file(&refused.environment, 1);
    assert_eq!(
        refused.secret_outcomes.get("GH_TOKEN"),
        Some(&StepCredentialOutcome::Met)
    );
    fixture.cloud.answer_secret(
        "GH_TOKEN",
        IntegrationAs::Any,
        Ok((IssuedTokenSide::Member, 2)),
    );
    let issued = resolver.resolve(require_both("issued")).unwrap();
    assert_eq!(
        issued.secret_outcomes.get("GH_TOKEN"),
        Some(&StepCredentialOutcome::Met)
    );
    let issued = issued.environment;
    assert_eq!(
        issued[OsStr::new("GH_TOKEN")],
        OsStr::new(&FakeAgentLoginCloud::secret_value("GH_TOKEN", 2))
    );
    let secret_file = PathBuf::from(&issued[OsStr::new("GH_TOKEN_FILE")]);
    assert_ne!(provider_file, secret_file);
    assert_eq!(
        fs::read(&secret_file).unwrap(),
        FakeAgentLoginCloud::secret_value("GH_TOKEN", 2).as_bytes()
    );
    let tokens = admitted.tokens.step_tokens().unwrap().upgrade().unwrap();
    let picks = serde_json::to_value(tokens.picks.snapshot()).unwrap();
    let picks = picks.as_array().unwrap();
    assert_eq!(picks.len(), 3);
    assert_eq!(picks[0]["kind"], "integration");
    assert_eq!(picks[0]["integration"], "github");
    assert_eq!(picks[0]["source"], "credential");
    assert_eq!(picks[2]["kind"], "secret");
    assert_eq!(picks[2]["integration"], "GH_TOKEN");
    assert_eq!(picks[2]["credentialId"], "itk_00000000000000000000000001");
    assert_eq!(picks[2]["replacedIntegration"], "github");
}

#[test]
fn a_refused_secret_reports_the_later_choice_when_it_becomes_available() {
    let fixture = Fixture::new();
    let admitted = fixture.admit_in(Some(CredentialMode::Cloud), ASSIGNMENT);
    let offer = offer_with_grant_tokens(
        &EnvironmentSnapshot::new([] as [(&str, &str); 0]),
        None,
        Some(&admitted.tokens),
        Vec::new(),
        Some(CredentialMode::Cloud),
    );
    let resolver = offer.commands.step_resolver().unwrap();
    fixture.cloud.answer_secret(
        "DEPLOY_KEY",
        IntegrationAs::Any,
        Err(SecretFailure::Refused {
            reason: SecretRefusal::Unauthorized,
            no_member: false,
        }),
    );
    resolver
        .resolve(secret_request("first", &["DEPLOY_KEY"]))
        .unwrap();

    fixture.cloud.answer_secret(
        "DEPLOY_KEY",
        IntegrationAs::Any,
        Ok((IssuedTokenSide::Org, 1)),
    );
    resolver
        .resolve(secret_request("second", &["DEPLOY_KEY"]))
        .unwrap();

    let tokens = admitted.tokens.step_tokens().unwrap().upgrade().unwrap();
    let picks = serde_json::to_value(tokens.picks.snapshot()).unwrap();
    let picks = picks.as_array().unwrap();
    assert_eq!(picks.len(), 2);
    assert_eq!(picks[0]["integration"], "DEPLOY_KEY");
    assert_eq!(picks[0]["source"], "none");
    assert_eq!(picks[1]["source"], "secret");
    assert_eq!(picks[1]["step"], "second");
    assert_eq!(picks[1]["reason"], "preferred_credential_available");
}

#[test]
fn a_secret_probe_detects_a_newly_available_secret_without_recording_a_pick() {
    let fixture = Fixture::new();
    let admitted = fixture.admit_in(Some(CredentialMode::Cloud), ASSIGNMENT);
    let offer = offer_with_grant_tokens(
        &EnvironmentSnapshot::new([] as [(&str, &str); 0]),
        None,
        Some(&admitted.tokens),
        Vec::new(),
        Some(CredentialMode::Cloud),
    );
    let resolver = offer.commands.step_resolver().unwrap();
    let tokens = admitted.tokens.step_tokens().unwrap().upgrade().unwrap();

    fixture.cloud.answer_secret(
        "DEPLOY_KEY",
        IntegrationAs::Any,
        Err(SecretFailure::Refused {
            reason: SecretRefusal::Unauthorized,
            no_member: false,
        }),
    );
    assert!(
        !resolver
            .probe_secret("DEPLOY_KEY", IntegrationAs::Any)
            .unwrap()
    );
    assert!(tokens.picks.snapshot().is_empty());

    fixture.cloud.answer_secret(
        "DEPLOY_KEY",
        IntegrationAs::Any,
        Ok((IssuedTokenSide::Org, 1)),
    );
    assert!(
        resolver
            .probe_secret("DEPLOY_KEY", IntegrationAs::Any)
            .unwrap()
    );
    assert!(tokens.picks.snapshot().is_empty());
}

#[test]
fn a_secret_lost_while_clouds_store_is_unavailable_is_recorded_as_cloud_unavailable() {
    let fixture = Fixture::new();
    let admitted = fixture.admit_in(Some(CredentialMode::Cloud), ASSIGNMENT);
    let offer = offer_with_grant_tokens(
        &EnvironmentSnapshot::new([] as [(&str, &str); 0]),
        None,
        Some(&admitted.tokens),
        Vec::new(),
        Some(CredentialMode::Cloud),
    );
    let resolver = offer.commands.step_resolver().unwrap();
    fixture.cloud.answer_secret(
        "DEPLOY_KEY",
        IntegrationAs::Any,
        Ok((IssuedTokenSide::Org, 1)),
    );
    let first = resolver
        .resolve(secret_request("first", &["DEPLOY_KEY"]))
        .unwrap()
        .environment;

    // The held file is gone, so the next step asks Cloud again.
    fs::remove_file(&first[OsStr::new("DEPLOY_KEY_FILE")]).unwrap();
    fixture.cloud.answer_secret(
        "DEPLOY_KEY",
        IntegrationAs::Any,
        Err(SecretFailure::Refused {
            reason: SecretRefusal::Unavailable,
            no_member: false,
        }),
    );
    let second = resolver
        .resolve(secret_request("second", &["DEPLOY_KEY"]))
        .unwrap()
        .environment;
    assert!(second.is_empty());

    let tokens = admitted.tokens.step_tokens().unwrap().upgrade().unwrap();
    let picks = serde_json::to_value(tokens.picks.snapshot()).unwrap();
    let picks = picks.as_array().unwrap();
    assert_eq!(picks.len(), 2);
    assert_eq!(picks[0]["source"], "secret");
    assert_eq!(picks[1]["source"], "none");
    assert_eq!(picks[1]["step"], "second");
    assert_eq!(picks[1]["reason"], "cloud_unavailable");
}

#[test]
fn a_refused_secret_uses_the_host_only_with_no_mode_and_no_private_names() {
    let fixture = Fixture::new();
    for key in ["DEPLOY_KEY", "GITHUB_TOKEN"] {
        fixture.cloud.answer_secret(
            key,
            IntegrationAs::Any,
            Err(SecretFailure::Refused {
                reason: SecretRefusal::Unauthorized,
                no_member: false,
            }),
        );
    }
    let process = EnvironmentSnapshot::new([
        ("DEPLOY_KEY", "host-key"),
        ("DEPLOY_KEY_FILE", "/host/key"),
        ("GITHUB_TOKEN", "runner-private"),
    ]);
    for mode in [None, Some(CredentialMode::Cloud)] {
        let admitted = fixture.admit_in(mode, ASSIGNMENT);
        let offer =
            offer_with_grant_tokens(&process, None, Some(&admitted.tokens), Vec::new(), mode);
        let resolver = offer.commands.step_resolver().unwrap();
        let answer = resolver
            .resolve(secret_request("refused", &["DEPLOY_KEY", "GITHUB_TOKEN"]))
            .unwrap();
        let expected = if mode.is_none() {
            [
                ("DEPLOY_KEY".into(), "host-key".into()),
                ("DEPLOY_KEY_FILE".into(), "/host/key".into()),
            ]
            .into()
        } else {
            StepCredentialEnvironment::new()
        };
        assert_eq!(answer.environment, expected);
        assert_eq!(
            answer.secret_outcomes.get("DEPLOY_KEY"),
            Some(&if mode.is_none() {
                StepCredentialOutcome::Met
            } else {
                StepCredentialOutcome::unmet(CredentialWaitReason::Missing)
            })
        );
        let tokens = admitted.tokens.step_tokens().unwrap().upgrade().unwrap();
        let picks = serde_json::to_value(tokens.picks.snapshot()).unwrap();
        assert_eq!(picks[0]["integration"], "DEPLOY_KEY");
        assert_eq!(
            picks[0]["source"],
            if mode.is_none() { "host" } else { "none" }
        );
        assert_eq!(picks[1]["integration"], "GITHUB_TOKEN");
        assert_eq!(picks[1]["source"], "none");
    }
}

#[test]
fn a_host_file_partner_alone_meets_a_refused_secret() {
    let fixture = Fixture::new();
    fixture.cloud.answer_secret(
        "DEPLOY_KEY",
        IntegrationAs::Any,
        Err(SecretFailure::Refused {
            reason: SecretRefusal::Unauthorized,
            no_member: false,
        }),
    );
    let process = EnvironmentSnapshot::new([("DEPLOY_KEY_FILE", "/host/key")]);
    let admitted = fixture.admit_in(None, ASSIGNMENT);
    let offer = offer_with_grant_tokens(&process, None, Some(&admitted.tokens), Vec::new(), None);
    let resolver = offer.commands.step_resolver().unwrap();
    let answer = resolver
        .resolve(secret_request("refused", &["DEPLOY_KEY"]))
        .unwrap();
    assert_eq!(
        answer.environment,
        [("DEPLOY_KEY_FILE".into(), "/host/key".into())].into()
    );
    // The step reads the host's file, so it does not hold for a Cloud secret.
    assert_eq!(
        answer.secret_outcomes.get("DEPLOY_KEY"),
        Some(&StepCredentialOutcome::Met)
    );
}

#[test]
fn only_missing_revoked_or_expired_required_secrets_can_hold_a_step() {
    let fixture = Fixture::new();
    let mode = Some(CredentialMode::Cloud);
    let admitted = fixture.admit_in(mode, ASSIGNMENT);
    let process = EnvironmentSnapshot::new([("DEPLOY_KEY", "host-key")]);
    let offer = offer_with_grant_tokens(&process, None, Some(&admitted.tokens), Vec::new(), mode);
    let resolver = offer.commands.step_resolver().unwrap();

    for (side, failure, expected) in [
        (
            IntegrationAs::Any,
            SecretFailure::Refused {
                reason: SecretRefusal::Unauthorized,
                no_member: false,
            },
            Some(StepCredentialOutcome::unmet(CredentialWaitReason::Missing)),
        ),
        (
            IntegrationAs::Any,
            SecretFailure::Refused {
                reason: SecretRefusal::Revoked,
                no_member: false,
            },
            Some(StepCredentialOutcome::unmet(CredentialWaitReason::Missing)),
        ),
        (
            IntegrationAs::Any,
            SecretFailure::Refused {
                reason: SecretRefusal::NeedsAttention,
                no_member: false,
            },
            Some(StepCredentialOutcome::unmet(CredentialWaitReason::Expired)),
        ),
        (
            IntegrationAs::Any,
            SecretFailure::Refused {
                reason: SecretRefusal::Unauthorized,
                no_member: true,
            },
            Some(StepCredentialOutcome::Unmet {
                reason: CredentialWaitReason::Missing,
                resets_at: None,
                no_member: true,
            }),
        ),
        (
            IntegrationAs::Any,
            SecretFailure::Refused {
                reason: SecretRefusal::Unavailable,
                no_member: false,
            },
            None,
        ),
        (
            IntegrationAs::Any,
            SecretFailure::Refused {
                reason: SecretRefusal::AssignmentNotCurrent,
                no_member: false,
            },
            None,
        ),
        (IntegrationAs::Any, SecretFailure::NoRoute, None),
        (
            IntegrationAs::Member,
            SecretFailure::Refused {
                reason: SecretRefusal::NoMember,
                no_member: false,
            },
            None,
        ),
    ] {
        fixture
            .cloud
            .answer_secret("DEPLOY_KEY", side, Err(failure));
        let mut request = secret_request("refused", &["DEPLOY_KEY"]);
        request.secrets[0].1 = side;
        let answer = resolver.resolve(request).unwrap();
        assert_eq!(
            answer.secret_outcomes.get("DEPLOY_KEY").copied(),
            expected,
            "{failure:?}"
        );
        assert!(!answer.environment.contains_key(OsStr::new("DEPLOY_KEY")));
    }
}

// A coding agent's key and a secret are asked for separately, and a required secret
// Cloud issues takes the key's variable: the harness then answers for the secret, so the
// step carries no identity of the key it did not use.
#[test]
fn a_required_secret_takes_the_variable_of_a_coding_agents_key() {
    const ORG_KEY: &str = "itk_01k0z6r1w8f4jy2m7q9v3x5abe";
    let fixture = Fixture::new();
    fixture.list(&[]);
    let anthropic = GrantProvider::token_service("anthropic").unwrap();
    fixture.cloud.answer_grant_token_at(
        anthropic.clone(),
        IntegrationAs::Org,
        FakeGrantToken::IssueFrom(ORG_KEY, 2),
    );
    let admitted = fixture.admit(ASSIGNMENT);
    let process = EnvironmentSnapshot::new([] as [(&str, &str); 0]);
    let offer = offer_with_grant_tokens(&process, None, Some(&admitted.tokens), Vec::new(), None);
    let resolver = offer.commands.step_resolver().unwrap();
    let require_both = |step| {
        let mut request = request(step, CLAUDE_CODE, IntegrationAs::Any);
        request
            .secrets
            .push(("ANTHROPIC_API_KEY".to_owned(), IntegrationAs::Any));
        request
    };

    fixture.cloud.answer_secret(
        "ANTHROPIC_API_KEY",
        IntegrationAs::Any,
        Err(SecretFailure::Refused {
            reason: SecretRefusal::Unauthorized,
            no_member: false,
        }),
    );
    let key_only = resolver.resolve(require_both("key")).unwrap();
    assert_eq!(
        key_only.environment[OsStr::new("ANTHROPIC_API_KEY")],
        OsStr::new(&fake_grant_token(anthropic.clone(), 2))
    );
    assert_eq!(
        key_only.identities.get(&CLAUDE_CODE),
        Some(&StepCredentialIdentity::Key {
            id: ORG_KEY.to_owned(),
            version: 2,
        })
    );

    fixture.cloud.answer_secret(
        "ANTHROPIC_API_KEY",
        IntegrationAs::Any,
        Ok((IssuedTokenSide::Member, 1)),
    );
    let replaced = resolver.resolve(require_both("secret")).unwrap();
    assert_eq!(
        replaced.environment[OsStr::new("ANTHROPIC_API_KEY")],
        OsStr::new(&FakeAgentLoginCloud::secret_value("ANTHROPIC_API_KEY", 1))
    );
    assert_eq!(
        fs::read(&replaced.environment[OsStr::new("ANTHROPIC_API_KEY_FILE")]).unwrap(),
        FakeAgentLoginCloud::secret_value("ANTHROPIC_API_KEY", 1).as_bytes()
    );
    assert_eq!(
        replaced.outcomes.get(&CLAUDE_CODE),
        Some(&StepCredentialOutcome::Met)
    );
    assert_eq!(replaced.identities.get(&CLAUDE_CODE), None);

    // The key went through the key service's request and the secret through its own.
    assert!(
        fixture
            .cloud
            .grant_requests()
            .iter()
            .all(|request| request.provider == anthropic)
    );
    assert!(
        fixture
            .cloud
            .secret_requests()
            .iter()
            .all(|request| request.key == "ANTHROPIC_API_KEY")
    );
    let tokens = admitted.tokens.step_tokens().unwrap().upgrade().unwrap();
    let picks = serde_json::to_value(tokens.picks.snapshot()).unwrap();
    let picks = picks.as_array().unwrap();
    assert_eq!(picks.len(), 3, "{picks:?}");
    assert_eq!(picks[0]["kind"], "integration");
    assert_eq!(picks[0]["integration"], "claude_code");
    assert_eq!(picks[0]["source"], "token");
    assert_eq!(picks[0]["credentialId"], ORG_KEY);
    assert_eq!(picks[1]["kind"], "secret");
    assert_eq!(picks[1]["source"], "none");
    assert_eq!(picks[2]["kind"], "secret");
    assert_eq!(picks[2]["integration"], "ANTHROPIC_API_KEY");
    assert_eq!(picks[2]["source"], "secret");
    assert_eq!(picks[2]["replacedIntegration"], "claude_code");
}

// The names of the retired token services are ordinary variables: a `cloud` runner
// keeps a forwarded host value, and a file that requires the name as a secret receives
// what Cloud issues, or nothing where Cloud refuses it.
#[test]
fn a_cloud_runner_forwards_a_retired_services_name_and_delivers_it_as_a_required_secret() {
    let fixture = Fixture::new();
    fixture.cloud.answer_credential_providers(Ok(vec![
        crate::agent_login::cloud::ListedProvider {
            provider: "github".to_owned(),
            token: "GH_TOKEN".to_owned(),
            token_file: "GH_TOKEN_FILE".to_owned(),
        },
    ]));
    let mode = Some(CredentialMode::Cloud);
    let admitted = fixture.admit_in(mode, ASSIGNMENT);
    let process = EnvironmentSnapshot::new([
        ("MERGIFY_TOKEN", "host-mergify-token"),
        ("GH_TOKEN", "host-github-token"),
    ]);
    let offer = offer_with_grant_tokens(&process, None, Some(&admitted.tokens), Vec::new(), mode);
    assert_eq!(
        offer.environment.variable(OsStr::new("MERGIFY_TOKEN")),
        Some(OsStr::new("host-mergify-token"))
    );
    assert_eq!(offer.environment.variable(OsStr::new("GH_TOKEN")), None);
    let resolver = offer.commands.step_resolver().unwrap();

    fixture.cloud.answer_secret(
        "MERGIFY_TOKEN",
        IntegrationAs::Any,
        Err(SecretFailure::Refused {
            reason: SecretRefusal::Unauthorized,
            no_member: false,
        }),
    );
    let refused = resolver
        .resolve(secret_request("refused", &["MERGIFY_TOKEN"]))
        .unwrap();
    assert!(refused.environment.is_empty());

    fixture.cloud.answer_secret(
        "MERGIFY_TOKEN",
        IntegrationAs::Any,
        Ok((IssuedTokenSide::Org, 1)),
    );
    let issued = resolver
        .resolve(secret_request("issued", &["MERGIFY_TOKEN"]))
        .unwrap();
    assert_eq!(
        issued.environment[OsStr::new("MERGIFY_TOKEN")],
        OsStr::new(&FakeAgentLoginCloud::secret_value("MERGIFY_TOKEN", 1))
    );
    // Nothing asks Cloud for a token of the retired service.
    assert!(
        fixture
            .cloud
            .grant_requests()
            .iter()
            .all(|request| request.provider.cloud_id() != "mergify")
    );
}

#[tokio::test]
async fn an_earlier_steps_file_keeps_its_own_refresh_after_any_promotes() {
    let fixture = Fixture::new();
    list_github(&fixture);
    fixture.cloud.answer_grant_token_at(
        GITHUB,
        IntegrationAs::Member,
        needs_attention(CredentialReason::Expired),
    );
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
        Vec::new(),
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
    let installation_file = token_file(&first.environment, 1);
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
    let member_file = token_file(&second.environment, 2);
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
