use std::fs;
use std::os::unix::ffi::OsStringExt as _;
use std::os::unix::fs::{FileTypeExt as _, PermissionsExt as _};

use useful_execution::{IntegrationAs, IntegrationProvider};

use super::*;

struct FixtureResolver;

impl StepCredentialResolver for FixtureResolver {
    fn resolve(&self, request: StepCredentialRequest) -> io::Result<StepCredentialEnvironment> {
        assert_eq!(request, fixture_request());
        Ok(fixture_environment())
    }
}

fn fixture_request() -> StepCredentialRequest {
    StepCredentialRequest {
        workflow_path: "release.yaml".into(),
        step: "publish".into(),
        requirements: vec![(IntegrationProvider::Github, IntegrationAs::Org)],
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
    let authority = StepCredentialSocket::bind(&private, Arc::new(FixtureResolver)).unwrap();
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
