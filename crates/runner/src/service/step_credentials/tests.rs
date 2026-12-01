use std::fs;
use std::os::unix::ffi::OsStringExt as _;
use std::os::unix::fs::{FileTypeExt as _, PermissionsExt as _};
use std::sync::Mutex;

use useful_execution::{
    IntegrationAs, IntegrationProvider, StepCredentialObservation, StepCredentialOutcome,
    StepCredentialRequirement,
};

use super::*;

#[derive(Default)]
struct FixtureResolver {
    observations: Mutex<Vec<StepCredentialObservation>>,
}

impl StepCredentialResolver for FixtureResolver {
    fn resolve(&self, request: StepCredentialRequest) -> io::Result<StepCredentialEnvironment> {
        assert_eq!(request, fixture_request());
        Ok(fixture_environment())
    }

    fn observe(&self, observation: StepCredentialObservation) -> bool {
        let refused = observation.outcome == StepCredentialOutcome::Refused;
        self.observations.lock().unwrap().push(observation);
        refused
    }
}

fn fixture_observation(outcome: StepCredentialOutcome) -> StepCredentialObservation {
    StepCredentialObservation {
        workflow_path: "release.yaml".into(),
        step: "publish".into(),
        provider: IntegrationProvider::Codex,
        outcome,
    }
}

fn fixture_request() -> StepCredentialRequest {
    StepCredentialRequest {
        workflow_path: "release.yaml".into(),
        step: "publish".into(),
        requirements: vec![StepCredentialRequirement {
            provider: IntegrationProvider::Github,
            side: IntegrationAs::Org,
            declared: true,
            names: vec!["GH_TOKEN".into(), "GH_TOKEN_FILE".into()],
        }],
    }
}

fn fixture_environment() -> StepCredentialEnvironment {
    [
        ("GH_TOKEN".into(), "fixture-token".into()),
        (
            "GH_TOKEN_FILE".into(),
            OsString::from_vec(b"/private/\xff-token".to_vec()),
        ),
    ]
    .into()
}

#[test]
fn the_private_socket_serves_its_resolver_until_the_authority_ends() {
    let root = tempfile::tempdir().unwrap();
    let private = root.path().join("long-assignment-name".repeat(8));
    fs::create_dir(&private).unwrap();
    let authority =
        StepCredentialSocket::bind(&private, Arc::new(FixtureResolver::default())).unwrap();
    let socket = private.join(SOCKET_FILE);
    let metadata = fs::symlink_metadata(&socket).unwrap();
    assert!(metadata.file_type().is_socket());
    assert_eq!(metadata.permissions().mode() & 0o777, 0o600);

    let resolver = SocketResolver(authority.address().to_owned());
    assert_eq!(
        resolver.resolve(fixture_request()).unwrap(),
        fixture_environment(),
    );

    drop(authority);
    assert_eq!(
        resolver.resolve(fixture_request()).unwrap_err().kind(),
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

    let refused = fixture_observation(StepCredentialOutcome::Refused);
    let exhausted = fixture_observation(StepCredentialOutcome::Exhausted {
        resets_at: Some(1_800_000_000),
    });
    assert!(resolver.observe(refused.clone()));
    assert!(!resolver.observe(exhausted.clone()));
    for outcome in [
        StepCredentialOutcome::Accepted,
        StepCredentialOutcome::Other,
    ] {
        assert!(!resolver.observe(fixture_observation(outcome)));
    }
    assert_eq!(
        fixture.observations.lock().unwrap().as_slice(),
        [refused, exhausted]
    );
}
