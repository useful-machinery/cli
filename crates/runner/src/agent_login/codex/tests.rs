use std::fs;
use std::os::unix::fs::symlink;

use super::*;

fn service_at(home: &Path) -> ServiceEnvironment {
    ServiceEnvironment::from_variables([("HOME", home.as_os_str().to_owned())])
}

#[test]
fn a_codex_login_in_the_default_home_under_the_services_home_is_its_own() {
    let state = tempfile::tempdir().unwrap();
    let home = state.path().join("service-home");
    fs::create_dir(&home).unwrap();
    let service = service_at(&home);
    assert!(!foreign_login(&service));

    let own = home.join(".codex");
    fs::create_dir(&own).unwrap();
    assert!(!foreign_login(&service));
    fs::write(own.join(AUTH_FILE), b"{\"operator\":true}").unwrap();
    assert!(foreign_login(&service));
    // It is only looked at: a link counts as present, whatever it names.
    fs::remove_file(own.join(AUTH_FILE)).unwrap();
    symlink(state.path().join("absent"), own.join(AUTH_FILE)).unwrap();
    assert!(foreign_login(&service));

    // A file the runner cannot tell is absent counts as present.
    fs::remove_file(own.join(AUTH_FILE)).unwrap();
    fs::remove_dir(&own).unwrap();
    fs::write(&own, b"").unwrap();
    assert!(foreign_login(&service));

    // An unset `HOME` names no login, and neither does one that is not
    // absolute: this one is a file of the package the tests run in, under
    // which a login could not be told absent.
    assert!(!foreign_login(&ServiceEnvironment::default()));
    assert!(Path::new("Cargo.toml").is_file());
    assert!(!foreign_login(&service_at(Path::new("Cargo.toml"))));
}
