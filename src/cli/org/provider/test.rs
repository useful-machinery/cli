use std::io::{self, Write};
use std::time::Duration;

use clap::Args;
use serde_json::json;
use useful_api::{
    MemberGrantApi, MemberGrantFailure, OrganizationProviderRow, OrganizationProviderRowLastTest,
    OrganizationProviderRowTestStart, OrganizationProviderRowTestStatus as TestStatus,
    ProviderRowRefusal, ProviderRowUntestable,
};
use useful_human_auth::Deployment;

use crate::cli::account::grant::browser;
use crate::cli::{
    ApiFailureResult, CommandResult, CommonArgs, JsonOutputKind, PrincipalAuthenticationArgs,
    PrincipalAuthenticationKind, StreamingJson, WaitTimeoutArgs, context, retry_delay,
    with_human_session_api, write_json_line,
};
use crate::exit_code::{ExitCode, OutcomeClass};

use super::super::connection::consent;
use super::{GROUP, ProviderOptions, ProviderTarget, failure_report, output};

#[derive(Debug, Args)]
pub(super) struct TestCommand {
    #[command(flatten)]
    target: ProviderTarget<StreamingJson>,
    #[command(flatten)]
    wait: WaitTimeoutArgs,
    #[arg(
        long,
        conflicts_with = "timeout",
        help = "Return after starting the test"
    )]
    no_wait: bool,
}

impl TestCommand {
    pub(super) fn execute(self, deployment: &Deployment) -> CommandResult {
        self.target.options.require_human_session()?;
        let ProviderTarget {
            provider,
            options: ProviderOptions { org, options },
        } = self.target;
        context::execute_in_keeping_exit(
            org,
            options,
            deployment,
            super::super::output::write_context_failure,
            |options, org| {
                let stop_provider = provider.clone();
                consent::authorize_with_stop::<MemberGrantApi>(
                    deployment.clone(),
                    options,
                    org.to_owned(),
                    Some(provider),
                    (),
                    (self.no_wait, self.wait.timeout),
                    move |d, org, outcome, id, json| {
                        stopped(d, org, &stop_provider, outcome, id, json)
                    },
                )
            },
        )
    }
}

// A listing is addressed by provider, but each observation must be about the test we started.
// The provider ID is a slug, so the first slash separates it from the opaque test ID.
pub(in crate::cli::org) struct Session {
    observation_key: String,
    result: TestResult,
}

enum TestResult {
    Started(OrganizationProviderRowTestStart),
    Observed(OrganizationProviderRow),
    Replaced,
}

impl Session {
    fn test(&self) -> Option<&OrganizationProviderRowLastTest> {
        match &self.result {
            TestResult::Started(start) => Some(&start.test),
            TestResult::Observed(row) => row.last_test.as_deref(),
            TestResult::Replaced => None,
        }
    }
}

impl consent::Provider for MemberGrantApi {
    const NAME: &'static str = "provider test";
    const AUTHORIZATION_CONTEXT: &'static str = "organization provider test";
    const LIFECYCLE_CONTEXT: &'static str = "organization provider lifecycle";
    type Session = Session;
    type Failure = MemberGrantFailure;
    type StartOptions = ();

    fn with_api<F: JsonOutputKind, T>(
        deployment: &Deployment,
        options: &CommonArgs<F, PrincipalAuthenticationArgs>,
        f: impl FnMut(&Self) -> Result<T, Self::Failure>,
    ) -> anyhow::Result<Result<T, Self::Failure>> {
        with_human_session_api(deployment, options.http.transport_policy(), f)
    }

    fn start(
        &self,
        org: &str,
        provider: Option<&str>,
        key: &str,
        _: &(),
    ) -> Result<Session, MemberGrantFailure> {
        let provider = provider.ok_or(MemberGrantFailure::InvalidInput)?;
        let start = self.test_organization_provider_row(org, provider, key)?;
        Ok(Session {
            observation_key: format!("{provider}/{}", start.test.id),
            result: TestResult::Started(start),
        })
    }

    fn session(&self, org: &str, observation_key: &str) -> Result<Session, MemberGrantFailure> {
        let (provider, id) = observation_key
            .split_once('/')
            .ok_or(MemberGrantFailure::InvalidInput)?;
        let result = self
            .list_organization_provider_rows(org)?
            .items
            .into_iter()
            .find(|row| row.provider == provider)
            .filter(|row| row.last_test.as_ref().is_some_and(|test| test.id == id))
            .map_or(TestResult::Replaced, TestResult::Observed);
        Ok(Session {
            observation_key: observation_key.to_owned(),
            result,
        })
    }

    fn session_id(session: &Session) -> &str {
        &session.observation_key
    }

    fn pending(session: &Session) -> bool {
        session
            .test()
            .is_some_and(|test| test.status == TestStatus::Pending)
    }

    fn unreachable(failure: &MemberGrantFailure) -> bool {
        matches!(failure, MemberGrantFailure::Unreachable { .. })
    }

    fn polling_backoff(failure: &MemberGrantFailure) -> Option<Duration> {
        match failure {
            MemberGrantFailure::RateLimited { retry_after } => Some(retry_delay(*retry_after)),
            _ => None,
        }
    }

    fn session_output(
        d: &Deployment,
        org: &str,
        session: &Session,
        json: bool,
    ) -> anyhow::Result<ExitCode> {
        session_output(d, org, session, json)
    }

    fn failure_output(
        d: &Deployment,
        org: &str,
        id: Option<&str>,
        _: Option<&str>,
        failure: &MemberGrantFailure,
        _: PrincipalAuthenticationKind,
        json: bool,
    ) -> anyhow::Result<ExitCode> {
        let deployment = d.fingerprint().api_url();
        let (provider, id) = id.and_then(|id| id.split_once('/')).unzip();
        if let MemberGrantFailure::ProviderRowRefused(ProviderRowRefusal::Untestable { reason }) =
            failure
        {
            return untestable(deployment, org, *reason, json);
        }
        let report = failure_report(deployment, org, failure);
        if !json {
            return report.write(deployment, false);
        }
        let mut event = serde_json::to_value(ApiFailureResult::with_retry_after(
            deployment,
            report.outcome,
            report.category,
            report.retry_after,
        ))?;
        event["organizationRef"] = json!(org);
        if let Some(provider) = provider {
            event["provider"] = json!(provider);
            event["testId"] = json!(id);
        }
        write_json_line(&event)?;
        Ok(report.class.exit_code())
    }
}

fn session_output(
    deployment: &Deployment,
    org: &str,
    session: &Session,
    json: bool,
) -> anyhow::Result<ExitCode> {
    let (provider, id) = session
        .observation_key
        .split_once('/')
        .ok_or_else(|| anyhow::anyhow!("invalid provider test observation key"))?;
    let test = session.test();
    let url = match &session.result {
        TestResult::Started(start) if start.test.status == TestStatus::Pending => {
            start.authorization_url.as_deref()
        }
        _ => None,
    };
    let state = match &session.result {
        TestResult::Observed(row) => Some(row.state),
        _ => None,
    };
    let show = show_command(org, provider);
    let pending = test.is_some_and(|test| test.status == TestStatus::Pending);
    if json {
        let outcome = test.map_or_else(
            || Ok("replaced".to_owned()),
            |test| output::label(test.status),
        )?;
        let mut event = json!({
            "schemaVersion": 1, "deployment": deployment.fingerprint().api_url(),
            "organizationRef": org, "provider": provider, "testId": id, "outcome": outcome,
        });
        if let Some(test) = test {
            event["test"] = serde_json::to_value(test)?;
        }
        if let Some(state) = state {
            event["state"] = serde_json::to_value(state)?;
        }
        if let Some(url) = url {
            event["authorizationUrl"] = json!(url);
        }
        if pending {
            event["showCommand"] = json!(show);
        }
        write_json_line(&event)?;
    } else {
        let mut out = io::stdout().lock();
        writeln!(out, "provider: {provider}")?;
        if let Some(test) = test {
            output::write_test(&mut out, test)?;
            if test.status == TestStatus::Superseded {
                writeln!(out, "The provider row changed while the test ran.")?;
            }
        } else {
            writeln!(
                out,
                "The provider test {id} was replaced or its row was removed."
            )?;
        }
        if let Some(state) = state {
            writeln!(out, "row state: {}", output::label(state)?)?;
        }
        if let Some(url) = url {
            writeln!(
                out,
                "\nOpen this URL to complete the provider test:\n  {url}"
            )?;
        }
        if pending {
            writeln!(out, "\nShow the latest result with:\n  {show}")?;
        }
        out.flush()?;
    }
    if let Some(url) = url
        && browser::available(|name| std::env::var_os(name))
    {
        browser::open(url);
    }
    Ok(match test.map(|test| test.status) {
        Some(TestStatus::Pending | TestStatus::Passed) => ExitCode::Success,
        _ => ExitCode::GeneralFailure,
    })
}

fn untestable(
    deployment: &str,
    org: &str,
    reason: Option<ProviderRowUntestable>,
    json: bool,
) -> anyhow::Result<ExitCode> {
    if json {
        write_json_line(&json!({
            "schemaVersion": 1, "deployment": deployment, "organizationRef": org,
            "outcome": "provider_row_untestable", "untestable": reason,
        }))?;
    } else {
        let mut err = io::stderr().lock();
        write!(err, "error: the provider row cannot be tested")?;
        if let Some(reason) = reason {
            write!(err, ": {}", output::label(reason)?)?;
        }
        writeln!(err)?;
    }
    Ok(OutcomeClass::GeneralFailure.exit_code())
}

fn stopped(
    deployment: &Deployment,
    org: &str,
    provider: &str,
    outcome: &str,
    id: Option<&str>,
    json: bool,
) -> anyhow::Result<()> {
    let id = id.and_then(|id| id.split_once('/')).map(|(_, id)| id);
    let show = show_command(org, provider);
    if json {
        write_json_line(&json!({
            "schemaVersion": 1, "deployment": deployment.fingerprint().api_url(),
            "organizationRef": org, "provider": provider, "testId": id,
            "outcome": outcome, "showCommand": show,
        }))?;
    } else {
        writeln!(
            io::stderr().lock(),
            "error: provider test {}\n\nShow the latest result with:\n  {show}",
            outcome.replace('_', " "),
        )?;
    }
    Ok(())
}

fn show_command(org: &str, provider: &str) -> String {
    format!("{GROUP} show {provider} --org {org}")
}
