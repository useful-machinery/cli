use std::fs;
use std::os::unix::ffi::OsStringExt as _;
use std::os::unix::fs::{FileTypeExt as _, PermissionsExt as _};
use std::sync::Mutex;

use useful_execution::{
    CredentialWaitReason, IntegrationAs, IntegrationProvider, StepCredentialEnvironment,
    StepCredentialObservation, StepCredentialRequirement,
};

use super::*;

fn requirement(
    provider: IntegrationProvider,
    side: IntegrationAs,
    declared: bool,
    names: &[&str],
) -> StepCredentialRequirement {
    StepCredentialRequirement {
        provider,
        side,
        declared,
        names: names.iter().copied().map(str::to_owned).collect(),
    }
}

#[derive(Default)]
struct FixtureResolver {
    releases: Mutex<Vec<(StepCredentialLease, Option<HarnessLoginOutcome>)>>,
    observations: Mutex<Vec<StepCredentialObservation>>,
    probes: Mutex<Vec<StepCredentialRequirement>>,
    secret_probes: Mutex<Vec<(String, IntegrationAs)>>,
    repairs: Mutex<Vec<(StepCredentialRequirement, FailedStepCredential)>>,
    run_has_no_member: Mutex<Option<bool>>,
}

impl StepCredentialResolver for FixtureResolver {
    fn resolve(&self, request: StepCredentialRequest) -> io::Result<StepCredentialAnswer> {
        assert_eq!(request, fixture_request());
        Ok(fixture_answer())
    }

    fn release(
        &self,
        lease: StepCredentialLease,
        outcome: Option<HarnessLoginOutcome>,
    ) -> io::Result<()> {
        self.releases.lock().unwrap().push((lease, outcome));
        Ok(())
    }

    fn probe(&self, requirement: &StepCredentialRequirement) -> io::Result<bool> {
        self.probes.lock().unwrap().push(requirement.clone());
        Ok(requirement.side == IntegrationAs::Org)
    }

    fn probe_secret(&self, key: &str, side: IntegrationAs) -> io::Result<bool> {
        self.secret_probes.lock().unwrap().push((key.into(), side));
        Ok(side == IntegrationAs::Org)
    }

    fn run_has_no_member(&self) -> io::Result<bool> {
        self.run_has_no_member
            .lock()
            .unwrap()
            .ok_or_else(|| io::Error::other("the fixture has no answer"))
    }

    fn observe(&self, observation: StepCredentialObservation) -> bool {
        let refused = observation.outcome == HarnessLoginOutcome::Refused;
        self.observations.lock().unwrap().push(observation);
        refused
    }

    fn probe_repair(
        &self,
        requirement: &StepCredentialRequirement,
        failed: &FailedStepCredential,
    ) -> io::Result<bool> {
        self.repairs
            .lock()
            .unwrap()
            .push((requirement.clone(), failed.clone()));
        Ok(requirement.provider == IntegrationProvider::Codex)
    }
}

fn key_identity() -> StepCredentialIdentity {
    StepCredentialIdentity::Key {
        id: "key-id".into(),
        version: 2,
    }
}

fn fixture_observation(outcome: HarnessLoginOutcome) -> StepCredentialObservation {
    StepCredentialObservation {
        workflow_path: "release.yaml".into(),
        step: "publish".into(),
        provider: IntegrationProvider::Codex,
        identity: Some(key_identity()),
        outcome,
    }
}

fn fixture_request() -> StepCredentialRequest {
    StepCredentialRequest {
        workflow_path: "release.yaml".into(),
        step: "publish".into(),
        requirements: vec![
            requirement(
                IntegrationProvider::Github,
                IntegrationAs::Org,
                true,
                &["GH_TOKEN", "GH_TOKEN_FILE"],
            ),
            requirement(
                IntegrationProvider::Linear,
                IntegrationAs::Any,
                true,
                &[
                    "USEFUL_LINEAR_ACCESS_TOKEN",
                    "USEFUL_LINEAR_ACCESS_TOKEN_FILE",
                ],
            ),
            requirement(
                IntegrationProvider::GitlabCom,
                IntegrationAs::Any,
                false,
                &["GITLAB_TOKEN"],
            ),
            requirement(
                IntegrationProvider::Codex,
                IntegrationAs::Member,
                true,
                &["CODEX_HOME"],
            ),
        ],
        withheld: vec![IntegrationProvider::parse("jira").unwrap()],
        secrets: vec![
            ("DEPLOY_KEY".to_owned(), IntegrationAs::Org),
            ("ROLLOUT_KEY".to_owned(), IntegrationAs::Org),
        ],
        retrying_credential_wait: true,
        agent: None,
    }
}

fn fixture_answer() -> StepCredentialAnswer {
    StepCredentialAnswer {
        environment: [
            ("GH_TOKEN".into(), "fixture-token".into()),
            ("DEPLOY_KEY".into(), "fixture-secret".into()),
            (
                "CLAUDE_CONFIG_DIR".into(),
                "/runner/sign-ins/fixture-login".into(),
            ),
            (
                "GH_TOKEN_FILE".into(),
                OsString::from_vec(b"/private/\xff-token".to_vec()),
            ),
        ]
        .into(),
        provider_names: BTreeMap::from([(
            IntegrationProvider::parse("jira").unwrap(),
            vec!["JIRA_TOKEN".to_owned(), "JIRA_TOKEN_FILE".to_owned()],
        )]),
        outcomes: [
            (IntegrationProvider::Github, StepCredentialOutcome::Met),
            (
                IntegrationProvider::Linear,
                StepCredentialOutcome::Unmet {
                    reason: CredentialWaitReason::Exhausted,
                    resets_at: Some(4_102_444_800),
                    no_member: true,
                },
            ),
            (
                IntegrationProvider::GitlabCom,
                StepCredentialOutcome::Unanswered,
            ),
            (
                IntegrationProvider::Codex,
                StepCredentialOutcome::Unavailable,
            ),
        ]
        .into(),
        secret_outcomes: BTreeMap::from([(
            "ROLLOUT_KEY".to_owned(),
            StepCredentialOutcome::unmet(CredentialWaitReason::Missing),
        )]),
        leases: vec![StepCredentialLease {
            id: "opaque-lease".into(),
            variable: "CLAUDE_CONFIG_DIR".into(),
        }],
        identities: BTreeMap::from([(IntegrationProvider::Codex, key_identity())]),
        private_directories: vec![PathBuf::from(OsString::from_vec(
            b"/runner/sign-ins/fixture-\xff-login".to_vec(),
        ))],
    }
}

#[test]
fn the_private_socket_serves_its_resolver_until_the_authority_ends() {
    let root = tempfile::tempdir().unwrap();
    let private = root.path().join("long-assignment-name".repeat(8));
    fs::create_dir(&private).unwrap();
    let inner = Arc::new(FixtureResolver::default());
    let authority = StepCredentialSocket::bind(&private, inner.clone()).unwrap();
    let socket = private.join(SOCKET_FILE);
    let metadata = fs::symlink_metadata(&socket).unwrap();
    assert!(metadata.file_type().is_socket());
    assert_eq!(metadata.permissions().mode() & 0o777, 0o600);

    let resolver = SocketResolver(authority.address().to_owned());
    assert_eq!(
        resolver.resolve(fixture_request()).unwrap(),
        fixture_answer(),
    );
    let org = fixture_request().requirements.remove(0);
    let passthrough = requirement(
        IntegrationProvider::ClaudeCode,
        IntegrationAs::Any,
        false,
        &[useful_execution::CLAUDE_CODE_LOGIN_VARIABLE],
    );
    assert!(resolver.probe(&org).unwrap());
    assert!(!resolver.probe(&passthrough).unwrap());
    assert_eq!(*inner.probes.lock().unwrap(), [org.clone(), passthrough]);

    let lease = fixture_answer().leases.remove(0);
    resolver
        .release(lease.clone(), Some(HarnessLoginOutcome::Refused))
        .unwrap();
    assert_eq!(
        *inner.releases.lock().unwrap(),
        [(lease, Some(HarnessLoginOutcome::Refused))]
    );

    drop(authority);
    assert_eq!(
        resolver.resolve(fixture_request()).unwrap_err().kind(),
        io::ErrorKind::NotFound,
    );
    assert_eq!(
        resolver.probe(&org).unwrap_err().kind(),
        io::ErrorKind::NotFound,
    );
    assert_eq!(
        fs::symlink_metadata(socket).unwrap_err().kind(),
        io::ErrorKind::NotFound,
    );
}

#[test]
fn credential_failures_cross_the_socket_to_the_bound_resolver() {
    let private = tempfile::tempdir().unwrap();
    let fixture = Arc::new(FixtureResolver::default());
    let authority = StepCredentialSocket::bind(private.path(), fixture.clone()).unwrap();
    let resolver = SocketResolver(authority.address().to_owned());

    let refused = fixture_observation(HarnessLoginOutcome::Refused);
    let exhausted = fixture_observation(HarnessLoginOutcome::Exhausted {
        resets_at: Some(1_800_000_000),
    });
    assert!(resolver.observe(refused.clone()));
    assert!(!resolver.observe(exhausted.clone()));
    assert!(!resolver.observe(fixture_observation(HarnessLoginOutcome::Accepted)));
    assert_eq!(
        fixture.observations.lock().unwrap().as_slice(),
        [refused, exhausted]
    );
    let requirement = requirement(
        IntegrationProvider::Codex,
        IntegrationAs::Any,
        true,
        &[useful_execution::CODEX_LOGIN_VARIABLE],
    );
    let failed = FailedStepCredential {
        identity: key_identity(),
        failed_at: "2026-12-01T12:00:00Z".into(),
    };
    assert!(resolver.probe_repair(&requirement, &failed).unwrap());
    assert_eq!(*fixture.repairs.lock().unwrap(), [(requirement, failed)]);
}

#[test]
fn a_secret_probe_crosses_the_socket_to_the_bound_resolver() {
    let private = tempfile::tempdir().unwrap();
    let fixture = Arc::new(FixtureResolver::default());
    let authority = StepCredentialSocket::bind(private.path(), fixture.clone()).unwrap();
    let resolver = SocketResolver(authority.address().to_owned());

    assert!(
        resolver
            .probe_secret("DEPLOY_KEY", IntegrationAs::Org)
            .unwrap()
    );
    assert!(
        !resolver
            .probe_secret("DEPLOY_KEY", IntegrationAs::Member)
            .unwrap()
    );
    assert_eq!(
        *fixture.secret_probes.lock().unwrap(),
        [
            ("DEPLOY_KEY".into(), IntegrationAs::Org),
            ("DEPLOY_KEY".into(), IntegrationAs::Member),
        ]
    );
}

#[test]
fn the_run_actor_question_crosses_the_socket_to_the_bound_resolver() {
    let private = tempfile::tempdir().unwrap();
    let fixture = Arc::new(FixtureResolver::default());
    let authority = StepCredentialSocket::bind(private.path(), fixture.clone()).unwrap();
    let resolver = SocketResolver(authority.address().to_owned());

    assert_eq!(
        resolver.run_has_no_member().unwrap_err().kind(),
        io::ErrorKind::Other,
    );
    for answer in [true, false] {
        *fixture.run_has_no_member.lock().unwrap() = Some(answer);
        assert_eq!(resolver.run_has_no_member().unwrap(), answer);
    }
}

#[tokio::test]
async fn a_waiting_resolution_leaves_the_socket_open_to_other_requests() {
    struct BlockingResolver {
        fixture: FixtureResolver,
        entered: Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
        release: Mutex<std::sync::mpsc::Receiver<()>>,
    }

    impl StepCredentialResolver for BlockingResolver {
        fn resolve(&self, request: StepCredentialRequest) -> io::Result<StepCredentialAnswer> {
            if request.step == "blocked" {
                self.entered
                    .lock()
                    .unwrap()
                    .take()
                    .unwrap()
                    .send(())
                    .unwrap();
                self.release.lock().unwrap().recv().unwrap();
                return Ok(fixture_answer());
            }
            self.fixture.resolve(request)
        }

        fn release(
            &self,
            lease: StepCredentialLease,
            outcome: Option<HarnessLoginOutcome>,
        ) -> io::Result<()> {
            self.fixture.release(lease, outcome)
        }

        fn probe(&self, requirement: &StepCredentialRequirement) -> io::Result<bool> {
            self.fixture.probe(requirement)
        }

        fn probe_repair(
            &self,
            requirement: &StepCredentialRequirement,
            failed: &FailedStepCredential,
        ) -> io::Result<bool> {
            self.fixture.probe_repair(requirement, failed)
        }

        fn observe(&self, observation: StepCredentialObservation) -> bool {
            self.fixture.observe(observation)
        }
    }

    use crate::service::with_watchdog;

    let private = tempfile::tempdir().unwrap();
    let (entered, waiting) = tokio::sync::oneshot::channel();
    let (release, released) = std::sync::mpsc::channel();
    let fixture = Arc::new(BlockingResolver {
        fixture: FixtureResolver::default(),
        entered: Mutex::new(Some(entered)),
        release: Mutex::new(released),
    });
    let authority = StepCredentialSocket::bind(private.path(), fixture.clone()).unwrap();
    let socket = authority.address().to_owned();
    let first = tokio::task::spawn_blocking({
        let socket = socket.clone();
        move || {
            let mut request = fixture_request();
            request.step = "blocked".to_owned();
            SocketResolver(socket).resolve(request)
        }
    });
    with_watchdog(waiting).await.unwrap().unwrap();

    let other = tokio::task::spawn_blocking({
        let socket = socket.clone();
        move || SocketResolver(socket).resolve(fixture_request())
    });
    let refusal = fixture_observation(HarnessLoginOutcome::Refused);
    let observing = tokio::task::spawn_blocking({
        let refusal = refusal.clone();
        move || SocketResolver(socket).observe(refusal)
    });
    let answers = with_watchdog(async { tokio::join!(other, observing) }).await;
    release.send(()).unwrap();
    assert_eq!(
        with_watchdog(first).await.unwrap().unwrap().unwrap(),
        fixture_answer()
    );
    let (resolved, observed) = answers.unwrap();
    assert_eq!(resolved.unwrap().unwrap(), fixture_answer());
    assert!(observed.unwrap());
    assert_eq!(
        fixture.fixture.observations.lock().unwrap().as_slice(),
        [refusal]
    );
}

struct BatchResolver {
    request: StepCredentialRequest,
    environment: StepCredentialEnvironment,
}

impl StepCredentialResolver for BatchResolver {
    fn resolve(&self, request: StepCredentialRequest) -> io::Result<StepCredentialAnswer> {
        assert_eq!(request, self.request);
        Ok(StepCredentialAnswer {
            environment: self.environment.clone(),
            ..StepCredentialAnswer::default()
        })
    }
}

#[test]
fn listed_integration_and_secret_requirements_fit_in_a_socket_request() {
    let providers: Vec<_> = (0..64)
        .map(|index| IntegrationProvider::parse(&format!("{}{index:02}", "a".repeat(61))).unwrap())
        .collect();
    let request = StepCredentialRequest {
        requirements: providers[..32]
            .iter()
            .map(|&provider| requirement(provider, IntegrationAs::Member, true, &[]))
            .collect(),
        withheld: providers[32..].to_vec(),
        secrets: (0..64)
            .map(|index| {
                (
                    format!("{}{index:02}", "S".repeat(62)),
                    IntegrationAs::Member,
                )
            })
            .collect(),
        ..fixture_request()
    };
    let mut encoded = serde_json::to_vec(&CredentialRequest::Resolve(request)).unwrap();
    encoded.push(b'\n');
    assert!(encoded.len() <= MAXIMUM_REQUEST_BYTES);
}

#[test]
fn the_socket_serves_the_largest_required_secret_batch() {
    let root = tempfile::tempdir().unwrap();
    let secrets: Vec<_> = (0..64)
        .map(|index| (format!("SECRET_{index}"), IntegrationAs::Org))
        .collect();
    let value = "z".repeat(4096);
    let component = format!("/{}", "z".repeat(200));
    let parent = format!("/private{}", component.repeat(19));
    let environment: StepCredentialEnvironment = secrets
        .iter()
        .flat_map(|(key, _)| {
            [
                (key.into(), value.as_str().into()),
                (
                    format!("{key}_FILE").into(),
                    format!("{parent}/{key}.secret").into(),
                ),
            ]
        })
        .collect();
    let request = StepCredentialRequest {
        secrets,
        ..fixture_request()
    };
    let authority = StepCredentialSocket::bind(
        root.path(),
        Arc::new(BatchResolver {
            request: request.clone(),
            environment: environment.clone(),
        }),
    )
    .unwrap();
    let resolver = SocketResolver(authority.address().to_owned());
    assert!(resolver.resolve(request).unwrap().environment == environment);
}
