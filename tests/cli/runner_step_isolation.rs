use std::fs;
use std::os::unix::fs::DirBuilderExt as _;

use super::assignment::{AssignmentFixture, Source};

#[tokio::test]
async fn a_replaced_sign_in_root_fails_the_step_at_start() {
    let fixture = AssignmentFixture::new(false, Source::Available);
    let mut session = fixture.connect(None).await;
    let sign_ins = session
        .state_directory()
        .join(".runner-agent-login/sign-ins");
    fs::rename(&sign_ins, sign_ins.with_file_name("sign-ins-original")).unwrap();
    fs::DirBuilder::new().mode(0o700).create(&sign_ins).unwrap();

    session.start(&fixture.offer).await;
    let finish = session.finish_tree(&fixture.offer, "failed").await;
    let detail = &finish["payload"]["outcome"]["primaryIssue"]["detail"];
    assert_eq!(detail["phase"], "start", "{detail}");
    assert_eq!(detail["code"], "command_launch_failed", "{detail}");
    assert!(!fixture.written.try_exists().unwrap());
}

#[tokio::test]
async fn an_isolated_step_keeps_the_runner_account_and_holds_no_privilege() {
    let fixture = AssignmentFixture::with_command_step(
        false,
        Source::Available,
        r#"cat /proc/self/status > "$3""#,
    );
    let mut session = fixture.connect(None).await;
    assert_eq!(session.hello["payload"]["isolatesSteps"], 1);
    session.start(&fixture.offer).await;
    session.finish(&fixture.offer, "succeeded").await;

    let host = fs::read_to_string("/proc/self/status").unwrap();
    let step = fs::read_to_string(&fixture.written).unwrap();
    for field in ["Uid", "Gid"] {
        let id = status_field(&host, field)[1];
        assert_eq!(status_field(&step, field), [id; 4], "{field}");
    }
    for field in ["CapInh", "CapPrm", "CapEff", "CapAmb"] {
        let capabilities = status_field(&step, field);
        assert_eq!(capabilities.len(), 1, "{field}");
        assert_eq!(
            u64::from_str_radix(capabilities[0], 16).unwrap(),
            0,
            "{field}"
        );
    }
    assert_eq!(status_field(&step, "NoNewPrivs"), ["1"]);
    assert_eq!(
        status_field(&step, "Groups").len(),
        status_field(&host, "Groups").len()
    );
}

fn status_field<'a>(status: &'a str, field: &str) -> Vec<&'a str> {
    status
        .lines()
        .filter_map(|line| line.split_once(':'))
        .find(|(name, _)| *name == field)
        .unwrap_or_else(|| panic!("missing {field} in process status"))
        .1
        .split_ascii_whitespace()
        .collect()
}
