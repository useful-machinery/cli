use std::fs;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

use super::*;
use crate::agent_login::cloud::{Delivery, LoginMaterial};
use crate::agent_login::codex::install_codex;
use crate::agent_login::directory::LoginDirectory;

const AGENT_LOGIN_ID: &str = "agl_01k0z6r1w8f4jy2m7q9v3x5abc";
const MATERIAL: &[u8] = b"{\"tokens\":{\"refresh_token\":\"rt-material-6f1d0c\"}}";

fn cli_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn validator() -> jsonschema::Validator {
    let schema: serde_json::Value = serde_json::from_slice(
        &fs::read(cli_root().join("schemas/runner-credentials-v3.schema.json")).unwrap(),
    )
    .unwrap();
    jsonschema::draft202012::new(&schema).unwrap()
}

fn time(seconds: i64) -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(seconds).unwrap()
}

/// A state directory as enrollment leaves it.
fn state_directory() -> tempfile::TempDir {
    let directory = tempfile::tempdir().unwrap();
    fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
    directory
}

#[test]
fn the_document_lives_beside_the_runner_state() {
    assert_eq!(
        readiness_path(Path::new("/var/lib/um-runner/state.json")),
        Path::new("/var/lib/um-runner/.runner-agent-logins.json")
    );
}

#[test]
fn the_document_records_an_install_without_its_material() {
    let login_root = tempfile::tempdir().unwrap();
    let directory = LoginDirectory::beside(&login_root.path().join("state.json"));
    let delivery = Delivery {
        provider: AgentLoginProvider::Codex,
        agent_login_id: AGENT_LOGIN_ID.to_owned(),
        generation: 3,
        record_schema_version: 1,
        material: LoginMaterial::from_bytes(MATERIAL),
    };
    let installation =
        install_codex(&directory, None, &delivery, time(1_794_444_900)).expect("an install");
    let document = ReadinessDocument {
        sign_ins: Vec::new(),
        updated_at: time(1_794_445_200),
        logins: vec![LoginReadiness {
            provider: AgentLoginProvider::Codex,
            state: AgentLoginState::Ready,
            checked_at: Some(time(1_794_445_200)),
            login: Some(RecordedLogin::Installed(installation.clone())),
            last_use: None,
            source: None,
        }],
        unknown: Vec::new(),
        declarations: Vec::new(),
    };
    let state = state_directory();
    let path = readiness_path(&state.path().join("state.json"));

    document.write(&path).unwrap();

    let bytes = fs::read(&path).unwrap();
    let value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert!(validator().is_valid(&value), "{value}");
    assert_eq!(
        value["providers"],
        serde_json::json!([
            {
                "provider": "codex",
                "state": "delivered",
                "credentialId": AGENT_LOGIN_ID,
                "generation": 3,
                "checkedAt": "2026-11-12T01:00:00Z",
                "installedAt": "2026-11-12T00:55:00Z",
                "installedPath": installation.installed_path.to_str().unwrap(),
            },
            {"provider": "github", "state": "not_delivered"},
            {"provider": "gitlab", "state": "not_delivered"},
            {"provider": "linear", "state": "not_delivered"},
        ])
    );
    for window in MATERIAL.windows(8) {
        assert!(
            !bytes
                .windows(window.len())
                .any(|candidate| candidate == window),
            "the readiness document holds login material"
        );
    }
    let metadata = fs::symlink_metadata(&path).unwrap();
    assert_eq!(metadata.mode() & 0o7777, 0o600);
    assert_eq!(
        ReadinessDocument::load(&path).unwrap().as_ref(),
        Some(&document)
    );
    assert_eq!(
        document
            .login(AgentLoginProvider::Codex)
            .and_then(LoginReadiness::installation),
        Some(&installation)
    );
}

#[test]
fn every_readiness_state_round_trips_and_a_missing_document_is_none() {
    let state = state_directory();
    let path = readiness_path(&state.path().join("state.json"));
    assert_eq!(ReadinessDocument::load(&path), Ok(None));

    let validator = validator();
    for (state, login) in [
        (AgentLoginState::Ready, None),
        (
            AgentLoginState::NotAuthorized,
            Some(RecordedLogin::Named(AGENT_LOGIN_ID.to_owned())),
        ),
        (AgentLoginState::Revoked, None),
        (
            AgentLoginState::ForeignLogin,
            Some(RecordedLogin::Named(AGENT_LOGIN_ID.to_owned())),
        ),
        (AgentLoginState::UnsupportedTarget, None),
        (AgentLoginState::StaleGeneration, None),
        (AgentLoginState::CloudUnavailable, None),
        (AgentLoginState::InstallFailed, None),
    ] {
        let document = ReadinessDocument {
            sign_ins: Vec::new(),
            updated_at: time(1_794_445_200),
            logins: vec![LoginReadiness {
                provider: AgentLoginProvider::Codex,
                state,
                checked_at: None,
                login,
                last_use: None,
                source: None,
            }],
            unknown: Vec::new(),
            declarations: Vec::new(),
        };
        document.write(&path).unwrap();
        let value: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        assert!(validator.is_valid(&value), "{value}");
        assert_eq!(ReadinessDocument::load(&path), Ok(Some(document)));
    }
    let entries = fs::read_dir(state.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect::<Vec<_>>();
    assert_eq!(entries, [READINESS_FILE]);
}

#[test]
fn the_last_use_of_an_install_round_trips_beside_it_and_only_there() {
    let state = state_directory();
    let path = readiness_path(&state.path().join("state.json"));
    let validator = validator();
    let installation = Installation {
        agent_login_id: AGENT_LOGIN_ID.to_owned(),
        generation: 2,
        installed_at: time(1_794_444_900),
        installed_path: PathBuf::from("/var/lib/um-runner/.runner-agent-login/codex/auth.json"),
    };
    for (outcome, resets_at) in [
        (UseOutcome::Accepted, None),
        (UseOutcome::Refused, None),
        (UseOutcome::Exhausted, None),
        (UseOutcome::Exhausted, Some(time(1_794_448_800))),
    ] {
        let document = ReadinessDocument {
            sign_ins: Vec::new(),
            updated_at: time(1_794_445_200),
            logins: vec![LoginReadiness {
                provider: AgentLoginProvider::Codex,
                state: AgentLoginState::Ready,
                checked_at: Some(time(1_794_445_200)),
                login: Some(RecordedLogin::Installed(installation.clone())),
                last_use: Some(LastUse {
                    outcome,
                    at: time(1_794_445_080),
                    resets_at,
                }),
                source: None,
            }],
            unknown: Vec::new(),
            declarations: Vec::new(),
        };
        document.write(&path).unwrap();

        let value: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        assert!(validator.is_valid(&value), "{value}");
        assert_eq!(
            value["providers"][0]["lastUse"],
            serde_json::to_value(outcome).unwrap()
        );
        assert_eq!(value["providers"][0]["lastUseAt"], "2026-11-12T00:58:00Z");
        assert_eq!(ReadinessDocument::load(&path), Ok(Some(document.clone())));
        // The control socket reports the last use with its time, but not
        // where the install is.
        let reported = serde_json::to_value(document.reported().unwrap()).unwrap();
        let entry = &reported["providers"][0];
        let resets_at = resets_at.map(|_| serde_json::json!("2026-11-12T02:00:00Z"));
        assert_eq!(value["providers"][0].get("resetsAt"), resets_at.as_ref());
        assert_eq!(entry.get("resetsAt"), resets_at.as_ref());
        assert_eq!(
            entry["lastUse"],
            serde_json::to_value(outcome).unwrap(),
            "{reported}"
        );
        assert_eq!(entry["lastUseAt"], "2026-11-12T00:58:00Z", "{reported}");
        assert!(entry.get("installedPath").is_none(), "{reported}");
    }

    let installed = serde_json::json!({
        "provider": "codex",
        "state": "delivered",
        "credentialId": AGENT_LOGIN_ID,
        "generation": 2,
        "installedAt": "2026-11-12T00:55:00Z",
        "installedPath": "/var/lib/um-runner/.runner-agent-login/codex/auth.json",
    });
    let with = |entry: &serde_json::Value, members: serde_json::Value| {
        let mut entry = entry.clone();
        entry
            .as_object_mut()
            .unwrap()
            .extend(members.as_object().unwrap().clone());
        entry
    };
    for entry in [
        // Without an install.
        serde_json::json!({
            "provider": "codex",
            "state": "delivered",
            "credentialId": AGENT_LOGIN_ID,
            "lastUse": "refused",
            "lastUseAt": "2026-11-12T00:58:00Z",
        }),
        // Without its time, or a time without a use.
        with(&installed, serde_json::json!({"lastUse": "accepted"})),
        with(
            &installed,
            serde_json::json!({"lastUseAt": "2026-11-12T00:58:00Z"}),
        ),
        // A use the runner does not record.
        with(
            &installed,
            serde_json::json!({"lastUse": "expired", "lastUseAt": "2026-11-12T00:58:00Z"}),
        ),
        with(
            &installed,
            serde_json::json!({
                "lastUse": "accepted",
                "lastUseAt": "2026-11-12T00:58:00Z",
                "resetsAt": "2026-11-12T02:00:00Z"
            }),
        ),
    ] {
        let written = serde_json::json!({
            "schemaVersion": 3,
            "signIns": [],
            "updatedAt": "2026-11-12T01:00:00Z",
            "providers": [entry],
        });
        assert!(!validator.is_valid(&written), "{written}");
        let _ = fs::remove_file(&path);
        fs::write(&path, serde_json::to_vec(&written).unwrap()).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(
            ReadinessDocument::load(&path),
            Err(ReadinessError::Invalid),
            "{written}"
        );
    }
}

#[test]
fn an_entry_for_a_provider_this_build_does_not_know_survives_a_rewrite_verbatim() {
    let state = state_directory();
    let path = readiness_path(&state.path().join("state.json"));
    let gemini = serde_json::json!({
        "provider": "gemini",
        "state": "awaiting_consent",
        "credentialId": AGENT_LOGIN_ID,
        "generation": 2,
        "checkedAt": "2026-11-12T00:50:00Z",
        "installedAt": "2026-11-12T00:45:00Z",
        "installedPath": "/var/lib/um-runner/.runner-agent-login/gemini/oauth.json",
    });
    let written = serde_json::json!({
        "schemaVersion": 3,
        "signIns": [],
        "updatedAt": "2026-11-12T00:50:00Z",
        "providers": [
            {"provider": "codex", "state": "revoked"},
            gemini,
            {"provider": "github", "state": "not_delivered"},
        ],
    });
    let validator = validator();
    assert!(validator.is_valid(&written), "{written}");
    fs::write(&path, serde_json::to_vec(&written).unwrap()).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();

    let mut document = ReadinessDocument::load(&path).unwrap().unwrap();
    assert_eq!(
        document.logins,
        [LoginReadiness {
            provider: AgentLoginProvider::Codex,
            state: AgentLoginState::Revoked,
            checked_at: None,
            login: None,
            last_use: None,
            source: None,
        }]
    );
    document.updated_at = time(1_794_445_200);
    document.logins[0].state = AgentLoginState::NotAuthorized;
    document.write(&path).unwrap();

    let value: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    assert!(validator.is_valid(&value), "{value}");
    let entries = value["providers"].as_array().unwrap();
    assert_eq!(
        entries
            .iter()
            .filter(|entry| entry["provider"] == "gemini")
            .collect::<Vec<_>>(),
        [&gemini]
    );
    assert_eq!(ReadinessDocument::load(&path), Ok(Some(document.clone())));
    // The control socket's providers are closed: the entry is not reported.
    let reported = document.reported().expect("the reported readiness");
    assert_eq!(reported.providers.len(), entries.len() - 1);
}

#[test]
fn rewriting_readiness_drops_the_selected_flag_and_legacy_claude_code_entry() {
    let state = state_directory();
    let path = readiness_path(&state.path().join("state.json"));
    write_raw(
        &path,
        &serde_json::json!({
            "schemaVersion": 3,
            "signIns": [],
            "updatedAt": "2026-11-12T01:00:00Z",
            "providers": [
                {
                    "provider": "codex", "state": "not_authorized",
                    "credentialId": AGENT_LOGIN_ID,
                    "checkedAt": "2026-11-12T01:00:00Z", "selected": true,
                },
                {
                    "provider": "claude_code", "state": "foreign_login",
                    "checkedAt": "2026-11-12T01:00:00Z", "selected": false,
                },
            ],
        }),
    );

    let document = ReadinessDocument::load(&path).unwrap().unwrap();

    let codex = document.login(AgentLoginProvider::Codex).unwrap();
    assert_eq!(codex.state, AgentLoginState::NotAuthorized);
    assert_eq!(
        codex.login,
        Some(RecordedLogin::Named(AGENT_LOGIN_ID.to_owned()))
    );
    assert!(document.login(AgentLoginProvider::ClaudeCode).is_none());
    document.write(&path).unwrap();
    let value: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    assert!(validator().is_valid(&value), "{value}");
    for entry in value["providers"].as_array().unwrap() {
        assert!(entry.get("selected").is_none(), "{value}");
        assert_ne!(entry["provider"], "claude_code", "{value}");
    }
    assert_eq!(ReadinessDocument::load(&path), Ok(Some(document.clone())));
    let reported = serde_json::to_value(document.reported().unwrap()).unwrap();
    for entry in reported["providers"].as_array().unwrap() {
        assert!(entry.get("selected").is_none(), "{reported}");
        assert_ne!(entry["provider"], "claude_code", "{reported}");
    }
}

#[test]
fn only_a_document_that_is_not_the_runners_record_is_replaced() {
    use std::io::ErrorKind;
    // Not the runner's private file, over its bound, or not this document:
    // it vouches for nothing and a setup replaces it.
    for replaced in [
        ReadinessError::Invalid,
        ReadinessError::Unreadable(ErrorKind::PermissionDenied),
        ReadinessError::Unreadable(ErrorKind::InvalidData),
    ] {
        assert!(replaced.replaceable(), "{replaced:?}");
    }
    // An I/O failure that kept the runner from reading it says nothing about
    // the document, which may still be the only record of an install.
    for kept in [
        ReadinessError::Unreadable(ErrorKind::Interrupted),
        ReadinessError::Unreadable(ErrorKind::Other),
        ReadinessError::Unreadable(ErrorKind::NotADirectory),
    ] {
        assert!(!kept.replaceable(), "{kept:?}");
    }
}

#[test]
fn reading_rejects_a_bad_record() {
    let state = state_directory();
    let path = readiness_path(&state.path().join("state.json"));
    let write = |value: serde_json::Value| {
        let _ = fs::remove_file(&path);
        fs::write(&path, serde_json::to_vec(&value).unwrap()).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    };

    let issued = serde_json::json!({
        "credentialId": GRANT_ID,
        "generation": 1,
        "expiresAt": "2026-11-12T09:00:00Z",
    });
    let github = |members: serde_json::Value| {
        let mut entry = serde_json::json!({"provider": "github"});
        entry
            .as_object_mut()
            .unwrap()
            .extend(members.as_object().unwrap().clone());
        serde_json::json!([entry])
    };
    let ready_with = |members: serde_json::Value| {
        let mut entry = issued.clone();
        entry
            .as_object_mut()
            .unwrap()
            .extend(members.as_object().unwrap().clone());
        entry["state"] = "delivered".into();
        github(entry)
    };
    for providers in [
        serde_json::json!([{"provider": "codex", "state": "not_delivered"}]),
        serde_json::json!([{"provider": "codex", "state": "needs_attention"}]),
        serde_json::json!([{"provider": "codex", "state": "delivered", "credentialId": GRANT_ID}]),
        serde_json::json!([{"provider": "gemini", "state": "delivered", "expiresAt": "2026-11-12T09:00:00Z"}]),
        // A ready OAuth entry without what was issued, or another state
        // with it.
        github(serde_json::json!({"state": "delivered"})),
        github(serde_json::json!({"state": "revoked", "credentialId": GRANT_ID})),
        github(serde_json::json!({"state": "not_authorized", "generation": 1})),
        // An installable provider's state, a malformed grant, a second entry.
        github(serde_json::json!({"state": "foreign_login"})),
        github(serde_json::json!({"state": "stale_generation"})),
        ready_with(serde_json::json!({"credentialId": AGENT_LOGIN_ID})),
        ready_with(serde_json::json!({"generation": 0})),
        ready_with(serde_json::json!({"expiresAt": "tomorrow"})),
        serde_json::json!([
            {"provider": "linear", "state": "revoked"},
            {"provider": "linear", "state": "not_authorized"},
        ]),
        // An agent login's members, a path or a token.
        github(serde_json::json!({"state": "revoked", "credentialId": AGENT_LOGIN_ID})),
        ready_with(serde_json::json!({"installedAt": "2026-11-12T00:55:00Z"})),
        ready_with(
            serde_json::json!({"installedPath": "/var/lib/um-runner/.runner-agent-login/github.token"}),
        ),
        ready_with(serde_json::json!({"accessToken": "synthetic-grant-access-token"})),
        serde_json::json!([{"provider": "codex", "state": "delivered", "generation": 1}]),
        serde_json::json!([
            {"provider": "codex", "state": "delivered"},
            {"provider": "codex", "state": "revoked"},
        ]),
        serde_json::json!([{"provider": "codex", "state": "delivered", "material": "x"}]),
        serde_json::json!([{"provider": "codex", "state": "awaiting_consent"}]),
        serde_json::json!([{"provider": "Gemini", "state": "delivered"}]),
        serde_json::json!([{"provider": "gemini", "state": "delivered", "generation": 1}]),
        serde_json::json!([{"provider": "gemini", "state": "delivered", "material": "x"}]),
        serde_json::json!([
            {"provider": "gemini", "state": "delivered"},
            {"provider": "gemini", "state": "revoked"},
        ]),
    ] {
        write(serde_json::json!({
            "schemaVersion": 3,
            "signIns": [],
            "updatedAt": "2026-11-12T01:00:00Z",
            "providers": providers,
        }));
        assert_eq!(
            ReadinessDocument::load(&path),
            Err(ReadinessError::Invalid),
            "{providers}"
        );
    }

    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(
        ReadinessDocument::load(&path),
        Err(ReadinessError::Unreadable(
            std::io::ErrorKind::PermissionDenied
        ))
    );
}

const GRANT_ID: &str = "pgr_01k0z6r1w8f4jy2m7q9v3x5abc";

/// A document holding nothing but `grants`, each recorded as an OAuth
/// provider's entry.
fn with_grants(grants: impl IntoIterator<Item = GrantReadiness>) -> ReadinessDocument {
    let mut document = ReadinessDocument {
        sign_ins: Vec::new(),
        updated_at: time(1_794_445_200),
        logins: Vec::new(),
        unknown: Vec::new(),
        declarations: Vec::new(),
    };
    for grant in grants {
        document.record_grant(grant);
    }
    document
}

fn write_raw(path: &Path, value: &serde_json::Value) {
    let _ = fs::remove_file(path);
    fs::write(path, serde_json::to_vec(value).unwrap()).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
}

#[test]
fn an_oauth_providers_ready_entry_survives_a_write_and_a_load_unchanged() {
    let state = state_directory();
    let path = readiness_path(&state.path().join("state.json"));
    let github = GrantReadiness {
        provider: AgentLoginProvider::Github,
        state: AgentLoginState::Ready,
        checked_at: Some(time(1_794_445_200)),
        issued: Some(IssuedGrant {
            issuer: Issuer::Grant(GRANT_ID.to_owned()),
            generation: 4,
            expires_at: time(1_794_474_000),
        }),
        run_id: None,
        ended_at: None,
        source: None,
    };
    let document = with_grants([github.clone()]);

    document.write(&path).unwrap();

    let value: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    assert!(validator().is_valid(&value), "{value}");
    // The entry holds what was issued, never a token or the path of a file;
    // a provider with no recorded entry is still `not_delivered`.
    assert_eq!(
        value["providers"],
        serde_json::json!([
            {
                "provider": "github",
                "state": "delivered",
                "credentialId": GRANT_ID,
                "generation": 4,
                "expiresAt": "2026-11-12T09:00:00Z",
                "checkedAt": "2026-11-12T01:00:00Z",
            },
            {"provider": "gitlab", "state": "not_delivered"},
            {"provider": "linear", "state": "not_delivered"},
        ])
    );
    let loaded = ReadinessDocument::load(&path).unwrap().unwrap();
    assert_eq!(loaded, document);
    assert_eq!(loaded.grant(AgentLoginProvider::Github), Some(&github));
    assert_eq!(loaded.grant(AgentLoginProvider::Gitlab), None);

    // Status carries the grant, its generation and the
    // expiry.
    let reported = serde_json::to_value(document.reported().unwrap()).unwrap();
    assert_eq!(
        reported["providers"][0],
        serde_json::json!({
            "provider": "github",
            "state": "delivered",
            "credentialId": GRANT_ID,
            "generation": 4,
            "expiresAt": "2026-11-12T09:00:00Z",
            "checkedAt": "2026-11-12T01:00:00Z",
        })
    );
}

const RUN_ID: &str = "run_01k0z6r1w8f4jy2m7q9v3x5abc";

/// `github` ready, recorded for the run `RUN_ID` at 01:00 and ended at
/// 01:05.
fn ended_github() -> GrantReadiness {
    GrantReadiness {
        provider: AgentLoginProvider::Github,
        state: AgentLoginState::Ready,
        checked_at: Some(time(1_794_445_200)),
        issued: Some(IssuedGrant {
            issuer: Issuer::Grant(GRANT_ID.to_owned()),
            generation: 4,
            expires_at: time(1_794_474_000),
        }),
        run_id: Some(RUN_ID.to_owned()),
        ended_at: Some(time(1_794_445_500)),
        source: None,
    }
}

#[test]
fn an_oauth_entry_with_its_run_and_end_survives_a_write_and_a_load_unchanged() {
    let state = state_directory();
    let path = readiness_path(&state.path().join("state.json"));
    let document = with_grants([ended_github()]);

    document.write(&path).unwrap();

    let value: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    assert!(validator().is_valid(&value), "{value}");
    assert_eq!(value["providers"][0]["runId"], RUN_ID);
    assert_eq!(value["providers"][0]["endedAt"], "2026-11-12T01:05:00Z");
    assert_eq!(ReadinessDocument::load(&path), Ok(Some(document.clone())));
    // The control socket reports both.
    let reported = serde_json::to_value(document.reported().unwrap()).unwrap();
    assert_eq!(reported["providers"][0]["runId"], RUN_ID);
    assert_eq!(reported["providers"][0]["endedAt"], "2026-11-12T01:05:00Z");

    // An entry recorded for a run that has not ended carries no end.
    let running = with_grants([GrantReadiness {
        ended_at: None,
        ..ended_github()
    }]);
    running.write(&path).unwrap();
    let value: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    assert!(value["providers"][0].get("endedAt").is_none(), "{value}");
    assert_eq!(ReadinessDocument::load(&path), Ok(Some(running)));
}

#[test]
fn each_entrys_source_survives_a_write_and_a_load_and_an_oauth_ones_only_beside_its_run() {
    let state = state_directory();
    let path = readiness_path(&state.path().join("state.json"));
    let mut document = with_grants([GrantReadiness {
        source: Some(CredentialSource::Credential),
        ..ended_github()
    }]);
    document.logins.push(LoginReadiness {
        provider: AgentLoginProvider::Codex,
        state: AgentLoginState::ForeignLogin,
        checked_at: Some(time(1_794_445_200)),
        login: None,
        last_use: None,
        source: Some(CredentialSource::Host),
    });

    document.write(&path).unwrap();

    let value: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    assert!(validator().is_valid(&value), "{value}");
    assert_eq!(value["providers"][0]["source"], "host", "{value}");
    assert_eq!(value["providers"][1]["source"], "credential", "{value}");
    assert!(value["providers"][2].get("source").is_none(), "{value}");
    assert_eq!(ReadinessDocument::load(&path), Ok(Some(document.clone())));
    // The control socket reports each beside its state.
    let reported = serde_json::to_value(document.reported().unwrap()).unwrap();
    assert_eq!(reported["providers"][0]["source"], "host", "{reported}");
    assert_eq!(
        reported["providers"][1]["source"], "credential",
        "{reported}"
    );

    // An OAuth entry's source is its run's: without the run it is neither
    // read nor written.
    let unrun = serde_json::json!({
        "schemaVersion": 3,
        "signIns": [],
        "updatedAt": "2026-11-12T01:00:00Z",
        "providers": [{
            "provider": "linear", "state": "not_delivered",
            "checkedAt": "2026-11-12T01:00:00Z", "source": "host",
        }],
    });
    assert!(!validator().is_valid(&unrun));
    write_raw(&path, &unrun);
    assert_eq!(ReadinessDocument::load(&path), Err(ReadinessError::Invalid));
    let entry = GrantReadiness {
        run_id: None,
        ended_at: None,
        source: Some(CredentialSource::Host),
        ..ended_github()
    };
    assert_eq!(
        with_grants([entry]).write(&path),
        Err(ReadinessError::WriteFailed(io::ErrorKind::InvalidData))
    );
}

#[test]
fn a_credential_record_without_run_or_end_times_still_loads() {
    let state = state_directory();
    let path = readiness_path(&state.path().join("state.json"));
    let fixture =
        cli_root().join("tests/fixtures/runner-credentials/v3/valid/credential-tokens.json");
    write_raw(
        &path,
        &serde_json::from_slice(&fs::read(fixture).unwrap()).unwrap(),
    );

    let document = ReadinessDocument::load(&path).unwrap().unwrap();

    let github = document.grant(AgentLoginProvider::Github).unwrap();
    assert_eq!(
        (github.state, github.run_id.as_deref(), github.ended_at),
        (AgentLoginState::Ready, None, None)
    );
    // Its `grantId` is still a grant's.
    assert_eq!(
        github.issued.as_ref().map(|issued| &issued.issuer),
        Some(&Issuer::Grant(GRANT_ID.to_owned()))
    );
    for provider in [AgentLoginProvider::Gitlab, AgentLoginProvider::Linear] {
        let entry = document.grant(provider).unwrap();
        assert_eq!((entry.run_id.as_deref(), entry.ended_at), (None, None));
    }
}

const CONNECTION_AUTHORIZATION_ID: &str = "cna_01k0z6r1w8f4jy2m7q9v3x5abc";

/// `ended_github` issued under the connection authorization, with `source`.
fn github_under_authorization(source: CredentialSource) -> GrantReadiness {
    let mut github = ended_github();
    if let Some(issued) = github.issued.as_mut() {
        issued.issuer = Issuer::ConnectionAuthorization(CONNECTION_AUTHORIZATION_ID.to_owned());
    }
    GrantReadiness {
        source: Some(source),
        ..github
    }
}

#[test]
fn githubs_entry_under_a_connection_authorization_survives_a_write_and_a_load_with_either_source() {
    let state = state_directory();
    let path = readiness_path(&state.path().join("state.json"));
    // After a switch during the run, the entry holds the ID that issued the
    // token now beside the source the admission settled, either way round.
    let granted_after_authorization = GrantReadiness {
        source: Some(CredentialSource::OrgIntegration),
        ..ended_github()
    };
    for github in [
        github_under_authorization(CredentialSource::OrgIntegration),
        github_under_authorization(CredentialSource::Credential),
        granted_after_authorization,
    ] {
        let document = with_grants([github.clone()]);

        document.write(&path).unwrap();

        let value: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        assert!(validator().is_valid(&value), "{value}");
        assert_eq!(ReadinessDocument::load(&path), Ok(Some(document.clone())));
        let entry = &value["providers"][0];
        let reported = serde_json::to_value(document.reported().unwrap()).unwrap();
        let reported = &reported["providers"][0];
        for member in ["credentialId", "authorizationId", "source"] {
            assert_eq!(entry.get(member), reported.get(member), "{member}");
        }
        assert_eq!(
            entry["source"],
            github.source.map_or("", CredentialSource::as_str)
        );
        match github.issued.map(|issued| issued.issuer) {
            Some(Issuer::ConnectionAuthorization(id)) => {
                assert_eq!(entry["authorizationId"], id.as_str(), "{entry}");
                assert!(entry.get("credentialId").is_none(), "{entry}");
            }
            Some(Issuer::Grant(id)) => {
                assert_eq!(entry["credentialId"], id.as_str(), "{entry}");
                assert!(entry.get("authorizationId").is_none(), "{entry}");
            }
            issuer => panic!("{issuer:?}"),
        }
    }
}

#[test]
fn the_pinned_document_of_githubs_entry_under_an_authorization_loads_as_it_reads() {
    let state = state_directory();
    let path = readiness_path(&state.path().join("state.json"));
    let fixture = cli_root()
        .join("tests/fixtures/runner-credentials/v3/valid/org-integration-credential-tokens.json");
    write_raw(
        &path,
        &serde_json::from_slice(&fs::read(fixture).unwrap()).unwrap(),
    );

    let document = ReadinessDocument::load(&path).unwrap().unwrap();

    let github = document.grant(AgentLoginProvider::Github).unwrap();
    assert_eq!(
        (
            github.state,
            github.issued.as_ref().map(|issued| &issued.issuer),
            github.source,
        ),
        (
            AgentLoginState::Ready,
            Some(&Issuer::ConnectionAuthorization(
                CONNECTION_AUTHORIZATION_ID.to_owned()
            )),
            Some(CredentialSource::OrgIntegration),
        )
    );
}

#[test]
fn only_githubs_entry_names_an_authorization_or_the_organizations_installation() {
    let state = state_directory();
    let path = readiness_path(&state.path().join("state.json"));
    let on = |provider, github: GrantReadiness| GrantReadiness { provider, ..github };
    for refused in [
        on(
            AgentLoginProvider::Gitlab,
            github_under_authorization(CredentialSource::Credential),
        ),
        on(
            AgentLoginProvider::Linear,
            github_under_authorization(CredentialSource::Credential),
        ),
        on(
            AgentLoginProvider::Linear,
            GrantReadiness {
                source: Some(CredentialSource::OrgIntegration),
                ..ended_github()
            },
        ),
    ] {
        assert_eq!(
            with_grants([refused.clone()]).write(&path),
            Err(ReadinessError::WriteFailed(io::ErrorKind::InvalidData)),
            "{refused:?}"
        );
    }
    // Nor does a coding agent's.
    let mut codex = with_grants([]);
    codex.logins.push(LoginReadiness {
        provider: AgentLoginProvider::Codex,
        state: AgentLoginState::NotAuthorized,
        checked_at: Some(time(1_794_445_200)),
        login: None,
        last_use: None,
        source: Some(CredentialSource::OrgIntegration),
    });
    assert_eq!(
        codex.write(&path),
        Err(ReadinessError::WriteFailed(io::ErrorKind::InvalidData))
    );
}

#[test]
fn a_run_or_an_end_is_refused_without_a_check_time_or_beside_an_installable_entry() {
    let state = state_directory();
    let path = readiness_path(&state.path().join("state.json"));
    let document = |entry: serde_json::Value| {
        serde_json::json!({
            "schemaVersion": 3,
            "signIns": [],
            "updatedAt": "2026-11-12T01:00:00Z",
            "providers": [entry],
        })
    };
    for entry in [
        serde_json::json!({"provider": "linear", "state": "revoked", "runId": RUN_ID}),
        serde_json::json!({"provider": "linear", "state": "revoked", "endedAt": "2026-11-12T01:05:00Z"}),
        serde_json::json!({
            "provider": "linear", "state": "not_delivered", "runId": RUN_ID,
            "endedAt": "2026-11-12T01:05:00Z",
        }),
        serde_json::json!({
            "provider": "linear", "state": "revoked", "checkedAt": "2026-11-12T01:00:00Z",
            "runId": "asn_01k0z6r1w8f4jy2m7q9v3x5abc",
        }),
        serde_json::json!({
            "provider": "linear", "state": "revoked", "checkedAt": "2026-11-12T01:00:00Z",
            "endedAt": "after the run",
        }),
        serde_json::json!({
            "provider": "codex", "state": "not_authorized", "checkedAt": "2026-11-12T01:00:00Z",
            "runId": RUN_ID,
        }),
        serde_json::json!({
            "provider": "gemini", "state": "awaiting_consent", "checkedAt": "2026-11-12T01:00:00Z",
            "endedAt": "2026-11-12T01:05:00Z",
        }),
    ] {
        write_raw(&path, &document(entry.clone()));
        assert_eq!(
            ReadinessDocument::load(&path),
            Err(ReadinessError::Invalid),
            "{entry}"
        );
    }
    // Nor does the runner write one.
    for entry in [
        GrantReadiness {
            checked_at: None,
            ..ended_github()
        },
        GrantReadiness {
            checked_at: None,
            ended_at: None,
            ..ended_github()
        },
        GrantReadiness {
            checked_at: None,
            run_id: None,
            ..ended_github()
        },
    ] {
        assert_eq!(
            with_grants([entry.clone()]).write(&path),
            Err(ReadinessError::WriteFailed(io::ErrorKind::InvalidData)),
            "{entry:?}"
        );
    }
}

#[test]
fn each_state_of_an_oauth_entry_round_trips() {
    let state = state_directory();
    let path = readiness_path(&state.path().join("state.json"));
    let validator = validator();
    // A provider the host provides is recorded `not_delivered` for the
    // run.
    for state in [
        AgentLoginState::NotDelivered,
        AgentLoginState::NotAuthorized,
        AgentLoginState::Revoked,
        AgentLoginState::NeedsAttention,
        AgentLoginState::UnsupportedTarget,
        AgentLoginState::CloudUnavailable,
        AgentLoginState::InstallFailed,
    ] {
        let entries = [
            AgentLoginProvider::Github,
            AgentLoginProvider::Gitlab,
            AgentLoginProvider::Linear,
        ]
        .map(|provider| GrantReadiness {
            provider,
            state,
            checked_at: Some(time(1_794_445_200)),
            issued: None,
            run_id: Some(RUN_ID.to_owned()),
            ended_at: None,
            source: None,
        });
        let document = with_grants(entries);
        document.write(&path).unwrap();
        let value: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        assert!(validator.is_valid(&value), "{value}");
        assert_eq!(value["providers"][1]["state"], state.as_str(), "{value}");
        assert_eq!(
            ReadinessDocument::load(&path),
            Ok(Some(document)),
            "{state:?}"
        );
    }
}

#[test]
fn an_oauth_entry_an_earlier_release_wrote_as_selected_loads_and_is_written_without_it() {
    let state = state_directory();
    let path = readiness_path(&state.path().join("state.json"));
    write_raw(
        &path,
        &serde_json::json!({
            "schemaVersion": 3,
            "signIns": [],
            "updatedAt": "2026-11-12T01:00:00Z",
            "providers": [
                {
                    "provider": "github", "state": "needs_attention",
                    "checkedAt": "2026-11-12T01:00:00Z", "selected": true, "runId": RUN_ID,
                },
                {"provider": "gitlab", "state": "not_delivered", "selected": false},
            ],
        }),
    );

    let document = ReadinessDocument::load(&path).unwrap().unwrap();

    assert_eq!(
        document.grant(AgentLoginProvider::Github),
        Some(&GrantReadiness {
            provider: AgentLoginProvider::Github,
            state: AgentLoginState::NeedsAttention,
            checked_at: Some(time(1_794_445_200)),
            issued: None,
            run_id: Some(RUN_ID.to_owned()),
            ended_at: None,
            source: None,
        })
    );
    assert_eq!(document.grant(AgentLoginProvider::Gitlab), None);
    document.write(&path).unwrap();
    let value: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    assert!(validator().is_valid(&value), "{value}");
    for entry in value["providers"].as_array().unwrap() {
        assert!(entry.get("selected").is_none(), "{value}");
    }
    let reported = serde_json::to_value(document.reported().unwrap()).unwrap();
    assert!(
        reported["providers"][0].get("selected").is_none(),
        "{reported}"
    );
}

#[test]
fn a_version_one_readiness_document_loads_and_is_written_as_version_three() {
    let state = state_directory();
    let path = readiness_path(&state.path().join("state.json"));
    let fixture = cli_root().join("tests/fixtures/runner-credentials/v1/readiness.json");
    let legacy: serde_json::Value = serde_json::from_slice(&fs::read(fixture).unwrap()).unwrap();
    write_raw(&path, &legacy);

    let document = ReadinessDocument::load(&path).unwrap().unwrap();
    let still_on_disk: serde_json::Value =
        serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    assert_eq!(still_on_disk, legacy);
    document.write(&path).unwrap();

    let written: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    let validator = validator();
    assert!(!validator.is_valid(&legacy));
    assert!(validator.is_valid(&written), "{written}");
    assert_eq!(written["schemaVersion"], 3);
    assert_eq!(written["signIns"], serde_json::json!([]));
    assert_eq!(written["updatedAt"], legacy["updatedAt"]);
    let mut expected = legacy["providers"].clone();
    for (index, old, new) in [
        (0, "agentLoginId", "credentialId"),
        (2, "agentLoginId", "credentialId"),
        (3, "connectionAuthorizationId", "authorizationId"),
        (4, "grantId", "credentialId"),
    ] {
        let entry = expected[index].as_object_mut().unwrap();
        let value = entry.remove(old).unwrap();
        entry.insert(new.to_owned(), value);
    }
    for index in [0, 3, 4] {
        expected[index]["state"] = "delivered".into();
    }
    expected[5]["state"] = "needs_attention".into();
    expected[0]["source"] = "credential".into();
    expected[3]["source"] = "org_integration".into();
    expected[4]["source"] = "credential".into();
    expected[0].as_object_mut().unwrap().remove("selected");
    expected
        .as_array_mut()
        .unwrap()
        .retain(|entry| entry["provider"] != "claude_code");
    assert_eq!(written["providers"], expected);
    assert_eq!(ReadinessDocument::load(&path), Ok(Some(document)));
}

#[test]
fn a_version_two_readiness_document_keeps_its_providers_and_starts_with_no_sign_ins() {
    let state = state_directory();
    let path = readiness_path(&state.path().join("state.json"));
    let fixture =
        cli_root().join("tests/fixtures/runner-credentials/v3/valid/credential-tokens.json");
    let mut legacy: serde_json::Value =
        serde_json::from_slice(&fs::read(fixture).unwrap()).unwrap();
    legacy["schemaVersion"] = 2.into();
    legacy.as_object_mut().unwrap().remove("signIns");
    write_raw(&path, &legacy);

    let document = ReadinessDocument::load(&path).unwrap().unwrap();
    assert!(document.sign_ins.is_empty());
    document.write(&path).unwrap();

    let written: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    assert!(validator().is_valid(&written), "{written}");
    for entry in legacy["providers"].as_array_mut().unwrap() {
        entry.as_object_mut().unwrap().remove("selected");
    }
    assert_eq!(written["providers"], legacy["providers"]);
    assert_eq!(written["signIns"], serde_json::json!([]));
}

#[test]
fn a_malformed_legacy_readiness_document_is_still_invalid() {
    let state = state_directory();
    let path = readiness_path(&state.path().join("state.json"));
    let fixture = cli_root().join("tests/fixtures/runner-credentials/v1/readiness.json");
    let legacy = fs::read_to_string(fixture).unwrap();

    for (before, after) in [
        (r#""schemaVersion": 1"#, r#""schemaVersion": 99"#),
        (
            r#""schemaVersion": 1"#,
            r#""schemaVersion": 1, "schemaVersion": 1"#,
        ),
        (r#""schemaVersion": 1"#, r#""schemaVersion": 2"#),
        (r#""generation": 3"#, r#""generation": 3, "generation": 3"#),
        (r#""lastUse": "refused""#, r#""lastUse": "unknown""#),
        (r#""agentLoginId":"#, r#""grantId":"#),
        (
            r#""agentLoginId":"#,
            r#""credentialId": null, "agentLoginId":"#,
        ),
        (
            r#""connectionAuthorizationId":"#,
            r#""grantId": "pgr_01k0z6r1w8f4jy2m7q9v3x5abc", "connectionAuthorizationId":"#,
        ),
    ] {
        let malformed = legacy.replacen(before, after, 1);
        assert_ne!(malformed, legacy);
        fs::write(&path, malformed).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(
            ReadinessDocument::load(&path),
            Err(ReadinessError::Invalid),
            "{after}"
        );
    }
}

#[test]
fn a_document_with_bare_oauth_entries_loads_and_writes_them_back() {
    let state = state_directory();
    let path = readiness_path(&state.path().join("state.json"));
    let fixture = cli_root().join("tests/fixtures/runner-credentials/v3/valid/readiness.json");
    let written: serde_json::Value = serde_json::from_slice(&fs::read(fixture).unwrap()).unwrap();
    write_raw(&path, &written);

    let document = ReadinessDocument::load(&path).unwrap().unwrap();

    for provider in [
        AgentLoginProvider::Github,
        AgentLoginProvider::Gitlab,
        AgentLoginProvider::Linear,
    ] {
        assert_eq!(document.grant(provider), None, "{provider:?}");
    }
    document.write(&path).unwrap();
    let rewritten: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    let oauth_rows = |value: &serde_json::Value| {
        value["providers"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|entry| {
                AgentLoginProvider::named(entry["provider"].as_str().unwrap())
                    .is_some_and(AgentLoginProvider::is_brokered)
            })
            .cloned()
            .collect::<Vec<_>>()
    };
    assert_eq!(oauth_rows(&written).len(), 3);
    assert_eq!(oauth_rows(&rewritten), oauth_rows(&written));
}

#[test]
fn recording_an_oauth_entry_replaces_the_providers_last_and_keeps_the_rest() {
    let entry = |provider, state| GrantReadiness {
        provider,
        state,
        checked_at: Some(time(1_794_445_200)),
        issued: None,
        run_id: None,
        ended_at: None,
        source: None,
    };
    let gemini = serde_json::json!({"provider": "gemini", "state": "awaiting_consent"});
    let state = state_directory();
    let path = readiness_path(&state.path().join("state.json"));
    write_raw(
        &path,
        &serde_json::json!({
            "schemaVersion": 3,
            "signIns": [],
            "updatedAt": "2026-11-12T01:00:00Z",
            "providers": [gemini, {"provider": "linear", "state": "revoked"}],
        }),
    );
    let mut document = ReadinessDocument::load(&path).unwrap().unwrap();

    document.record_grant(entry(
        AgentLoginProvider::Linear,
        AgentLoginState::CloudUnavailable,
    ));
    document.record_grant(entry(
        AgentLoginProvider::Github,
        AgentLoginState::NotAuthorized,
    ));

    assert_eq!(
        document.grant(AgentLoginProvider::Linear),
        Some(&entry(
            AgentLoginProvider::Linear,
            AgentLoginState::CloudUnavailable
        ))
    );
    document.write(&path).unwrap();
    let value: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    assert!(validator().is_valid(&value), "{value}");
    let providers = value["providers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| (entry["provider"].as_str(), entry["state"].as_str()))
        .collect::<Vec<_>>();
    assert_eq!(
        providers,
        [
            (Some("gemini"), Some("awaiting_consent")),
            (Some("github"), Some("not_authorized")),
            (Some("gitlab"), Some("not_delivered")),
            (Some("linear"), Some("cloud_unavailable")),
        ]
    );
    assert_eq!(ReadinessDocument::load(&path), Ok(Some(document)));
}

#[test]
fn canonical_schema_and_the_runner_accept_only_valid_readiness_fixtures() {
    let validator = validator();
    let state = state_directory();
    let document = readiness_path(&state.path().join("state.json"));
    let fixtures = cli_root().join("tests/fixtures/runner-credentials/v3");
    for (kind, expected) in [("valid", true), ("invalid", false)] {
        for entry in fs::read_dir(fixtures.join(kind)).unwrap() {
            let path = entry.unwrap().path();
            let bytes = fs::read(&path).unwrap();
            let value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(validator.is_valid(&value), expected, "{}", path.display());
            let _ = fs::remove_file(&document);
            fs::write(&document, &bytes).unwrap();
            fs::set_permissions(&document, fs::Permissions::from_mode(0o600)).unwrap();
            let loaded = ReadinessDocument::load(&document);
            assert_eq!(loaded.is_ok(), expected, "{}", path.display());
            // What the runner writes back, the schema accepts.
            if let Ok(Some(loaded)) = loaded {
                loaded.write(&document).unwrap();
                let written: serde_json::Value =
                    serde_json::from_slice(&fs::read(&document).unwrap()).unwrap();
                assert!(validator.is_valid(&written), "{written}");
            }
        }
    }
}
