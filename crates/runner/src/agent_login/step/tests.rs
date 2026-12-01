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
    TokenFailureRefusal, TokenFailureReportFailure,
};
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
const CLAUDE_CODE: IntegrationProvider = IntegrationProvider::ClaudeCode;
const WORKFLOW: &str = "workflow.yaml";
const UNAUTHORIZED: FakeGrantToken =
    FakeGrantToken::Fail(GrantTokenFailure::Refused(GrantTokenRefusal::Unauthorized));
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
        requirements: vec![StepCredentialRequirement {
            provider,
            side,
            declared: true,
            names: provider
                .step_credential_names()
                .iter()
                .copied()
                .map(str::to_owned)
                .collect(),
        }],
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
        Vec::new(),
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
    let offer = offer_with_grant_tokens(&process, None, Some(&admitted.tokens), Vec::new(), None);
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
        let offer =
            offer_with_grant_tokens(&process, None, Some(&admitted.tokens), Vec::new(), mode);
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
    let token = "sk-ant-oat01-runners-test-token";
    let directory = LoginDirectory::beside(&fixture.state_path());
    directory::ensure_private_directory(directory.path()).unwrap();
    directory::write_file(
        &directory.claude_code_token(),
        token.as_bytes(),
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
        Some(OsStr::new(token)),
    );
    let resolver = offer.commands.step_resolver().unwrap();

    let resolved = resolver
        .resolve(StepCredentialRequest {
            workflow_path: WORKFLOW.to_owned(),
            step: "key-only".to_owned(),
            requirements: vec![StepCredentialRequirement {
                provider: IntegrationProvider::ClaudeCode,
                side: IntegrationAs::Any,
                declared: false,
                names: vec!["ANTHROPIC_API_KEY".to_owned()],
            }],
        })
        .unwrap();
    assert_eq!(
        resolved,
        [("ANTHROPIC_API_KEY".into(), "service-anthropic-key".into())].into()
    );
    assert!(fixture.cloud.grant_requests().is_empty());
}

#[test]
fn claude_code_any_and_member_prefer_the_sign_in_but_org_uses_its_key() {
    let fixture = Fixture::new();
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
    let token = "sk-ant-oat01-runners-test-token";
    let directory = LoginDirectory::beside(&fixture.state_path());
    directory::ensure_private_directory(directory.path()).unwrap();
    directory::write_file(
        &directory.claude_code_token(),
        token.as_bytes(),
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
    let resolver = offer.commands.step_resolver().unwrap();

    for side in [IntegrationAs::Any, IntegrationAs::Member] {
        assert_eq!(
            resolver
                .resolve(request("native", CLAUDE_CODE, side))
                .unwrap(),
            [(CLAUDE_CODE_LOGIN_VARIABLE.into(), token.into())].into()
        );
    }
    assert!(fixture.cloud.grant_requests().is_empty());
    assert!(!resolver.observe(observation("native", StepCredentialOutcome::Refused)));
    assert!(fixture.cloud.token_failure_reports().is_empty());

    assert_eq!(
        resolver
            .resolve(request("org", CLAUDE_CODE, IntegrationAs::Org))
            .unwrap(),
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
            (CLAUDE_CODE_LOGIN_VARIABLE, "host-sign-in"),
        ]);
        let offer =
            offer_with_grant_tokens(&process, None, Some(&admitted.tokens), Vec::new(), None);
        let resolver = offer.commands.step_resolver().unwrap();

        assert_eq!(
            resolver
                .resolve(request("any", CLAUDE_CODE, IntegrationAs::Any))
                .unwrap(),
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
        let history = tokens.picks.history(WORKFLOW, CLAUDE_CODE);
        assert_eq!(
            history.lock().unwrap().as_ref().unwrap().last,
            Some(StepCredentialPick {
                source: CredentialPickSource::Token {
                    credential_id: picked_id.to_owned(),
                },
                side: Some(picked_side),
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
        first[OsStr::new(CLAUDE_CODE_API_KEY_VARIABLE)],
        OsStr::new(&fake_grant_token(anthropic.clone(), 3))
    );
    let parallel = resolver
        .resolve(request("parallel", CLAUDE_CODE, IntegrationAs::Org))
        .unwrap();
    assert_eq!(
        parallel[OsStr::new(CLAUDE_CODE_API_KEY_VARIABLE)],
        OsStr::new(&fake_grant_token(anthropic.clone(), 2))
    );
    assert!(resolver.observe(observation("first", StepCredentialOutcome::Refused)));
    let reports = fixture.cloud.token_failure_reports();
    assert_eq!(reports.len(), 1);
    assert_eq!(reports[0].assignment_id, ASSIGNMENT);
    assert_eq!(reports[0].token_id, MEMBER_KEY);
    assert_eq!(reports[0].version, 3);
    assert_eq!(reports[0].outcome, TokenFailureOutcome::Refused);

    fixture
        .cloud
        .answer_grant_token_at(anthropic.clone(), IntegrationAs::Member, NEEDS_ATTENTION);
    let next = resolver
        .resolve(request("next", CLAUDE_CODE, IntegrationAs::Any))
        .unwrap();
    assert_eq!(
        next[OsStr::new(CLAUDE_CODE_API_KEY_VARIABLE)],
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

    for outcome in [
        StepCredentialOutcome::Accepted,
        StepCredentialOutcome::Other,
    ] {
        assert!(resolver.observe(observation("next", outcome)));
    }
    assert_eq!(fixture.cloud.token_failure_reports().len(), 1);
    let resets_at = Some(1_794_500_000);
    assert!(resolver.observe(observation(
        "next",
        StepCredentialOutcome::Exhausted { resets_at },
    )));
    let reports = fixture.cloud.token_failure_reports();
    assert_eq!(reports.len(), 2);
    assert_eq!(reports[1].token_id, ORG_KEY);
    assert_eq!(reports[1].version, 2);
    assert_eq!(
        reports[1].outcome,
        TokenFailureOutcome::Exhausted { resets_at }
    );

    fixture
        .cloud
        .answer_grant_token_at(anthropic, IntegrationAs::Org, NEEDS_ATTENTION);
    let org_after_limit = resolver
        .resolve(request("org-after-limit", CLAUDE_CODE, IntegrationAs::Org))
        .unwrap();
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
        assert!(resolver.observe(observation("first", StepCredentialOutcome::Refused)));
        assert_eq!(fixture.cloud.token_failure_reports().len(), 1);
        fixture
            .cloud
            .answer_grant_token_at(anthropic, IntegrationAs::Member, NEEDS_ATTENTION);
        let after = resolver
            .resolve(request("next", CLAUDE_CODE, IntegrationAs::Any))
            .unwrap();
        assert_eq!(after, before, "{failure:?}");
        assert_eq!(fixture.cloud.grant_requests().len(), 1, "{failure:?}");
    }
}

fn observation(step: &str, outcome: StepCredentialOutcome) -> StepCredentialObservation {
    StepCredentialObservation {
        workflow_path: WORKFLOW.to_owned(),
        step: step.to_owned(),
        provider: CLAUDE_CODE,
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
            Some((CLAUDE_CODE_LOGIN_VARIABLE, "host-sign-in")),
        ),
        (
            None,
            None,
            Some("host-sign-in"),
            Some((CLAUDE_CODE_LOGIN_VARIABLE, "host-sign-in")),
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
                .chain(host_token.map(|token| (CLAUDE_CODE_LOGIN_VARIABLE, token)))
                .chain(host_key.map(|key| ("ANTHROPIC_API_KEY", key))),
        );
        let offer =
            offer_with_grant_tokens(&process, None, Some(&admitted.tokens), Vec::new(), mode);
        let resolver = offer.commands.step_resolver().unwrap();

        assert_eq!(
            resolver
                .resolve(request("fallback", CLAUDE_CODE, IntegrationAs::Any))
                .unwrap(),
            expected
                .map(|(name, value)| (name.into(), value.into()))
                .into_iter()
                .collect::<StepCredentialEnvironment>()
        );
        assert!(!resolver.observe(observation("fallback", StepCredentialOutcome::Refused)));
        assert!(fixture.cloud.token_failure_reports().is_empty());

        let mut forwarded = request("forwarded", CLAUDE_CODE, IntegrationAs::Any);
        forwarded.requirements[0].declared = false;
        forwarded.requirements[0].names = vec![BEDROCK_SELECTOR.to_owned()];
        let resolved = resolver.resolve(forwarded).unwrap();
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
                .unwrap();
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
                assert!(pick.get("authorizationId").is_none());
                let history = tokens.picks.history(WORKFLOW, CLAUDE_CODE);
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

#[test]
fn sc_agentcred_5_a_members_sign_in_takes_precedence_over_a_forwarded_provider_selector() {
    let variables = [(BEDROCK_SELECTOR, "1"), ("AWS_REGION", "us-west-2")];
    let fixture = Fixture::serving(&variables);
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
    let token = "sk-ant-oat01-runners-test-token";
    let directory = LoginDirectory::beside(&fixture.state_path());
    directory::ensure_private_directory(directory.path()).unwrap();
    directory::write_file(
        &directory.claude_code_token(),
        token.as_bytes(),
        ".test-token",
    )
    .unwrap();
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
            .unwrap(),
        [(CLAUDE_CODE_LOGIN_VARIABLE.into(), token.into())].into()
    );
    assert!(fixture.cloud.grant_requests().is_empty());
    assert_eq!(
        resolver
            .resolve(request("org", CLAUDE_CODE, IntegrationAs::Org))
            .unwrap(),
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
        .unwrap();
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
        let history = tokens.picks.history(WORKFLOW, IntegrationProvider::Codex);
        assert_eq!(
            history.lock().unwrap().as_ref().unwrap().last,
            Some(StepCredentialPick {
                source: CredentialPickSource::Token {
                    credential_id: ORG_KEY.to_owned(),
                },
                side: Some(IssuedTokenSide::Org),
            })
        );
    }

    drop(admitted.tokens);
    assert!(!home.exists());
}

#[test]
fn codex_uses_the_runner_login_for_any_and_the_mode_fallback_for_org() {
    let fixture = Fixture::new();
    fixture.list(&[]);
    let openai = GrantProvider::token_service("openai").unwrap();
    fixture
        .cloud
        .answer_grant_token_at(openai.clone(), IntegrationAs::Org, UNAUTHORIZED);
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
        let offer = offer_with_grant_tokens(
            &process,
            Some(&directory),
            Some(&admitted.tokens),
            Vec::new(),
            mode,
        );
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
        assert_eq!(fixture.cloud.grant_requests().len(), before);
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
        let requests = fixture.cloud.grant_requests();
        let [org_request] = &requests[before..] else {
            panic!("expected an organization key request");
        };
        assert_eq!(org_request.provider, openai);
        assert_eq!(org_request.side, IntegrationAs::Org);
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
