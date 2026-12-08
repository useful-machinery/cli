//! Show and list a Cloud run's Publications in the organization in effect.
//! `list` takes `RUN` as its positional argument. `show` takes a Publication ID and `--run RUN`.
//! Both resolve the run in Cloud.

use std::io::{self, Write};
use std::time::Duration;

use anyhow::{Context, anyhow};
use clap::{Args, Subcommand};
use serde::Serialize;

use super::cloud_api::output::redacted_human_url;
use super::target::{CloudOptions, CloudRunArg, CloudRunOption, InCloud};
use crate::cli;
use crate::cli::context::OrgArgs;
use crate::exit_code::{ExitCode, OutcomeClass};
use useful_api::{
    HttpTransportPolicy, Publication, PublicationApi, PublicationFailure, PublicationList,
    PublicationState,
};
use useful_human_auth::Deployment;

pub(super) const ABOUT: &str = "Read a run's publications";
const PATH: &[&str] = &["workflow", "run", "publication"];
const LIST: &str = "useful workflow run publication list";
const SHOW: &str = "useful workflow run publication show";

#[derive(Debug, Args)]
pub(super) struct Command {
    #[command(subcommand)]
    command: Option<PublicationCommand>,
}

#[derive(Debug, Subcommand)]
enum PublicationCommand {
    #[command(about = "List a run's publications")]
    List(ListCommand),
    #[command(about = "Show a publication's state")]
    Show(ShowCommand),
}

#[derive(Debug, Args)]
struct PublicationWaitArgs {
    #[arg(long, help = "Wait for a terminal publication")]
    wait: bool,

    #[arg(
        long,
        requires = "wait",
        value_name = "DURATION",
        value_parser = cli::parse_wait_timeout,
        help = cli::WAIT_TIMEOUT_HELP
    )]
    timeout: Option<Duration>,
}

#[derive(Debug, Args)]
struct ShowCommand {
    #[arg(
        value_name = "PUBLICATION",
        value_parser = parse_publication_id,
        help = "Publication ID"
    )]
    publication: String,

    #[command(flatten)]
    run: CloudRunOption,

    #[command(flatten)]
    wait: PublicationWaitArgs,

    #[command(flatten)]
    org: OrgArgs,

    #[command(flatten)]
    options: CloudOptions,
}

#[derive(Debug, Args)]
struct ListCommand {
    #[command(flatten)]
    run: CloudRunArg,

    #[command(flatten)]
    pagination: cli::PaginationArgs,

    #[command(flatten)]
    org: OrgArgs,

    #[command(flatten)]
    options: CloudOptions,
}

impl Command {
    pub(super) fn execute(self) -> cli::CommandResult {
        match self.command {
            None => cli::print_help(PATH),
            Some(PublicationCommand::Show(command)) => command.execute(),
            Some(PublicationCommand::List(command)) => command.execute(),
        }
    }
}

/// The Cloud run `RUN` names for the leaf `command`, or the leaf's result when none is found:
/// an ID is the run of that ID, whose 404 on the leaf's own read is the leaf's `not_found`.
macro_rules! find {
    ($command:expr, $leaf:expr) => {
        match $command.run.find(
            &$command.org,
            &$command.options.authentication,
            &$command.options.http,
            $leaf,
            $command.options.json,
        ) {
            Ok(cloud) => cloud,
            Err(result) => return result,
        }
    };
}

impl ShowCommand {
    fn output_context(&self, cloud: &InCloud) -> WaitOutputContext {
        WaitOutputContext {
            deployment: cloud.deployment.fingerprint().api_url().to_owned(),
            organization: cloud.organization.clone(),
            run_id: cloud.run_id.clone(),
            publication_id: self.publication.clone(),
            json: self.options.json,
        }
    }

    fn execute(self) -> cli::CommandResult {
        let cloud = find!(self, SHOW);
        if self.wait.wait {
            self.execute_waiting(cloud)
        } else {
            self.execute_without_wait(cloud)
        }
    }

    fn execute_without_wait(self, cloud: InCloud) -> cli::CommandResult {
        cli::execute_read_only_with_signals("Cloud publication show", move |control| {
            let deployment = &cloud.deployment;
            let result = with_api(
                deployment,
                self.options.http.transport_policy(),
                &self.options.authentication,
                |api| api.get(&cloud.organization, &cloud.run_id, &self.publication),
            )?;
            cli::complete_read_only_output(control, || {
                write_show(
                    &ReadOutputContext {
                        deployment: deployment.fingerprint().api_url(),
                        organization: &cloud.organization,
                        run_id: &cloud.run_id,
                        publication_id: Some(&self.publication),
                        authentication: self.options.authentication.kind(),
                        json: self.options.json,
                    },
                    result,
                )
                .map_err(Into::into)
            })
        })
    }

    fn execute_waiting(self, cloud: InCloud) -> cli::CommandResult {
        let timeout = self.wait.timeout;
        let timeout_context = self.output_context(&cloud);

        cli::execute_observation_with_signals_and_timeout(
            "Cloud publication show --wait",
            timeout,
            move |control| self.execute_waiting_blocking(&cloud, control),
            // Run and Publication retain separate typed API/session and timeout renderers; only
            // their polling state machine is shared.
            move || write_wait_timeout(&timeout_context).map_err(Into::into),
        )
    }

    fn execute_waiting_blocking(
        self,
        cloud: &InCloud,
        control: &cli::BlockingObservationControl,
    ) -> cli::CommandResult {
        let deployment = &cloud.deployment;
        let clock = cli::SystemObservationClock;
        let reference = PublicationObservationReference {
            organization: &cloud.organization,
            run_id: &cloud.run_id,
            publication_id: &self.publication,
        };
        let transport_policy = self.options.http.transport_policy();
        let result = wait_for_terminal_publication(
            || {
                observe_publication(
                    deployment,
                    transport_policy,
                    &self.options.authentication,
                    reference,
                )
            },
            PublicationObservationFailure::retryable,
            self.wait.timeout,
            control,
            &clock,
        );
        if !control.begin_completion() {
            return Ok(ExitCode::GeneralFailure);
        }
        let wait_context = self.output_context(cloud);
        let read_context = ReadOutputContext {
            deployment: &wait_context.deployment,
            organization: &wait_context.organization,
            run_id: &wait_context.run_id,
            publication_id: Some(&wait_context.publication_id),
            authentication: self.options.authentication.kind(),
            json: wait_context.json,
        };
        write_wait_observation(result, &read_context, &wait_context)
    }
}

impl ListCommand {
    fn execute(self) -> cli::CommandResult {
        let cloud = find!(self, LIST);
        cli::execute_read_only_with_signals("Cloud publication list", move |control| {
            let deployment = &cloud.deployment;
            let result = with_api(
                deployment,
                self.options.http.transport_policy(),
                &self.options.authentication,
                |api| {
                    api.list(
                        &cloud.organization,
                        &cloud.run_id,
                        self.pagination.limit,
                        self.pagination.cursor.as_deref(),
                    )
                },
            )?;
            cli::complete_read_only_output(control, || {
                // List and show retain separate result envelopes despite sharing run coordinates.
                write_list(
                    &ReadOutputContext {
                        deployment: deployment.fingerprint().api_url(),
                        organization: &cloud.organization,
                        run_id: &cloud.run_id,
                        publication_id: None,
                        authentication: self.options.authentication.kind(),
                        json: self.options.json,
                    },
                    result,
                )
                .map_err(Into::into)
            })
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum TerminalPublicationState {
    Succeeded,
    Failed,
}

impl TerminalPublicationState {
    const fn outcome(self) -> &'static str {
        match self {
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
        }
    }

    const fn heading(self) -> &'static str {
        match self {
            Self::Succeeded => "✓ Publication succeeded.",
            Self::Failed => "✗ Publication failed.",
        }
    }
}

type WaitObservation = cli::TerminalObservation<Publication, TerminalPublicationState>;

#[derive(Clone, Copy)]
struct PublicationObservationReference<'a> {
    organization: &'a str,
    run_id: &'a str,
    publication_id: &'a str,
}

enum PublicationObservationFailure {
    Api(PublicationFailure),
    Command(anyhow::Error),
}

impl PublicationObservationFailure {
    fn retryable(&self) -> bool {
        matches!(self, Self::Api(failure) if failure.retryable_observation())
    }
}

fn observe_publication(
    deployment: &Deployment,
    transport_policy: HttpTransportPolicy,
    authentication: &cli::PrincipalAuthenticationArgs,
    reference: PublicationObservationReference<'_>,
) -> Result<Publication, PublicationObservationFailure> {
    with_api(deployment, transport_policy, authentication, |api| {
        api.get(
            reference.organization,
            reference.run_id,
            reference.publication_id,
        )
    })
    .map_err(PublicationObservationFailure::Command)?
    .map_err(PublicationObservationFailure::Api)
}

fn wait_for_terminal_publication<E>(
    observe: impl FnMut() -> Result<Publication, E>,
    retryable_failure: impl Fn(&E) -> bool,
    timeout: Option<Duration>,
    control: &impl cli::ObservationControl,
    clock: &impl cli::ObservationClock,
) -> Result<WaitObservation, E> {
    cli::wait_for_terminal_observation(
        observe,
        terminal_publication_state,
        retryable_failure,
        timeout,
        control,
        clock,
    )
}

fn terminal_publication_state(publication: &Publication) -> Option<TerminalPublicationState> {
    match publication.state {
        PublicationState::Queued | PublicationState::Running => None,
        PublicationState::Succeeded => Some(TerminalPublicationState::Succeeded),
        PublicationState::Failed => Some(TerminalPublicationState::Failed),
    }
}

fn parse_publication_id(value: &str) -> Result<String, String> {
    if useful_support::valid_typed_id(value, "pub_") {
        Ok(value.to_owned())
    } else {
        Err(
            "must be an exact Publication ID (pub_ followed by 26 lowercase ULID characters)"
                .to_owned(),
        )
    }
}

fn with_api<T>(
    deployment: &Deployment,
    transport_policy: HttpTransportPolicy,
    authentication: &cli::PrincipalAuthenticationArgs,
    mut operation: impl FnMut(&PublicationApi) -> Result<T, PublicationFailure>,
) -> anyhow::Result<Result<T, PublicationFailure>> {
    let client = cli::human_session_client(transport_policy)?;
    cli::execute_selected_api_operation(
        cli::principal_api_context(
            &client,
            deployment,
            authentication,
            "acquire human session for Cloud publication",
        ),
        |access_token| {
            let api = PublicationApi::new(
                deployment.fingerprint().api_url(),
                access_token,
                transport_policy,
            )
            .map_err(|error| anyhow!(error))
            .context("prepare Cloud publication networking")?;
            Ok(operation(&api))
        },
        PublicationFailure::credential_rejected,
        || PublicationFailure::Unauthenticated,
        PublicationFailure::Unreachable,
    )
}

struct ReadOutputContext<'a> {
    deployment: &'a str,
    organization: &'a str,
    run_id: &'a str,
    publication_id: Option<&'a str>,
    authentication: cli::PrincipalAuthenticationKind,
    json: bool,
}

struct WaitOutputContext {
    deployment: String,
    organization: String,
    run_id: String,
    publication_id: String,
    json: bool,
}

fn write_show(
    context: &ReadOutputContext<'_>,
    result: Result<Publication, PublicationFailure>,
) -> anyhow::Result<ExitCode> {
    match result {
        Ok(publication) => {
            write_publication_result(context, &publication, "found", "✓ Publication found.")
        }
        Err(failure) => write_read_failure(context, &failure),
    }
}

fn write_wait_terminal(
    context: &ReadOutputContext<'_>,
    publication: &Publication,
    state: TerminalPublicationState,
) -> anyhow::Result<ExitCode> {
    write_publication_result(context, publication, state.outcome(), state.heading())
}

fn write_wait_observation(
    result: Result<WaitObservation, PublicationObservationFailure>,
    read_context: &ReadOutputContext<'_>,
    wait_context: &WaitOutputContext,
) -> cli::CommandResult {
    match result {
        Ok(WaitObservation::Terminal { resource, state }) => {
            write_wait_terminal(read_context, &resource, state)
        }
        Ok(WaitObservation::TimedOut) => write_wait_timeout(wait_context),
        Ok(WaitObservation::Stopped) => Ok(ExitCode::GeneralFailure),
        Err(PublicationObservationFailure::Api(failure)) => {
            write_read_failure(read_context, &failure)
        }
        Err(PublicationObservationFailure::Command(error)) => return Err(error.into()),
    }
    .map_err(Into::into)
}

fn write_publication_result(
    context: &ReadOutputContext<'_>,
    publication: &Publication,
    outcome: &'static str,
    heading: &str,
) -> anyhow::Result<ExitCode> {
    if context.json {
        cli::write_pretty_json(&PublicationResult {
            schema_version: 1,
            deployment: context.deployment,
            outcome,
            publication,
        })
        .context("write Cloud publication result")?;
    } else {
        let mut output = io::stdout().lock();
        writeln!(output, "{heading}\n")?;
        write_publication_human(&mut output, publication, HumanPublicationLayout::Details)?;
        writeln!(output, "deployment: {}", context.deployment)?;
    }
    Ok(ExitCode::Success)
}

fn write_wait_timeout(context: &WaitOutputContext) -> anyhow::Result<ExitCode> {
    if context.json {
        cli::write_pretty_json(&cli::ObservationResult {
            schema_version: 1,
            deployment: &context.deployment,
            outcome: "timed_out",
            organization_ref: &context.organization,
            run_id: &context.run_id,
            publication_id: Some(&context.publication_id),
            category: None,
        })
        .context("write Cloud publication timeout")?;
    } else {
        writeln!(
            io::stderr().lock(),
            "error: Cloud publication observation reached its timeout\n\npublication: {}\nrun: {}\norganization: {}\n\nRun the command again with --wait and a longer --timeout, or omit --timeout.",
            context.publication_id,
            context.run_id,
            context.organization
        )?;
    }
    Ok(ExitCode::GeneralFailure)
}

fn write_list(
    context: &ReadOutputContext<'_>,
    result: Result<PublicationList, PublicationFailure>,
) -> anyhow::Result<ExitCode> {
    match result {
        Ok(page) => {
            if context.json {
                cli::write_cloud_list_json(
                    context.deployment,
                    &page.items,
                    page.next_cursor.as_deref(),
                )
                .context("write Cloud publication list")?;
            } else {
                let mut output = io::stdout().lock();
                writeln!(output, "✓ Publications listed.\n")?;
                for publication in &page.items {
                    write_publication_human(
                        &mut output,
                        publication,
                        HumanPublicationLayout::Summary,
                    )?;
                }
                if !page.items.is_empty() {
                    writeln!(output)?;
                }
                if let Some(cursor) = page.next_cursor {
                    writeln!(output, "next cursor: {}", cursor.escape_default())?;
                }
                writeln!(output, "deployment: {}", context.deployment)?;
            }
            Ok(ExitCode::Success)
        }
        Err(failure) => write_read_failure(context, &failure),
    }
}

#[derive(Clone, Copy)]
enum HumanPublicationLayout {
    Details,
    Summary,
}

fn write_publication_human(
    output: &mut impl Write,
    publication: &Publication,
    layout: HumanPublicationLayout,
) -> anyhow::Result<()> {
    let state = enum_text(&publication.state)?;
    if matches!(layout, HumanPublicationLayout::Summary) {
        writeln!(
            output,
            "publication: {} · export: {} · state: {state}",
            publication.id, publication.export_name
        )?;
        if let Some(outcome) = publication.outcome {
            writeln!(output, "  outcome: {}", enum_text(&outcome)?)?;
        }
        if let Some(failure) = publication.failure.as_deref() {
            writeln!(
                output,
                "  failure: {} · phase: {} · retryable: {}",
                enum_text(&failure.code)?,
                enum_text(&failure.phase)?,
                failure.retryable
            )?;
            if let Some(diagnostic) = failure.diagnostic.as_deref() {
                cli::write_publication_diagnostic(output, diagnostic, "    ")?;
            }
        }
        if let Some(pull_request) = publication.pull_request.as_ref().and_then(Option::as_deref) {
            let url = redacted_human_url(&pull_request.url)?;
            writeln!(output, "  pull request: {}", url.escape_default())?;
        }
        if let Some(mr) = publication
            .merge_request
            .as_ref()
            .and_then(Option::as_deref)
        {
            let url = redacted_human_url(&mr.url)?;
            writeln!(
                output,
                "  merge request !{}: {}",
                mr.iid,
                url.escape_default()
            )?;
        }
        return Ok(());
    }

    writeln!(output, "publication: {}", publication.id)?;
    writeln!(output, "run: {}", publication.run_id)?;
    writeln!(output, "export: {}", publication.export_name)?;
    writeln!(output, "state: {state}")?;
    writeln!(output, "version: {}", publication.version)?;
    writeln!(output, "repository: {}", publication.target.full_name)?;
    writeln!(
        output,
        "base branch: {}",
        publication.target.base_branch.escape_default()
    )?;
    writeln!(
        output,
        "destination branch: {}",
        publication.target.destination_branch
    )?;
    if let Some(outcome) = publication.outcome {
        writeln!(output, "outcome: {}", enum_text(&outcome)?)?;
    }
    if let Some(branch) = publication.branch.as_deref() {
        writeln!(output, "branch: {}", enum_text(&branch.disposition)?)?;
        let url = redacted_human_url(&branch.url)?;
        writeln!(output, "branch url: {}", url.escape_default())?;
    }
    if let Some(pull_request) = publication.pull_request.as_ref().and_then(Option::as_deref) {
        writeln!(output, "pull request: {}", pull_request.number)?;
        writeln!(
            output,
            "pull request state: {}",
            enum_text(&pull_request.state)?
        )?;
        let url = redacted_human_url(&pull_request.url)?;
        writeln!(output, "pull request url: {}", url.escape_default())?;
    }
    if let Some(mr) = publication
        .merge_request
        .as_ref()
        .and_then(Option::as_deref)
    {
        writeln!(output, "merge request: !{}", mr.iid)?;
        writeln!(output, "merge request state: {}", enum_text(&mr.state)?)?;
        let url = redacted_human_url(&mr.url)?;
        writeln!(output, "merge request url: {}", url.escape_default())?;
    }
    if let Some(failure) = publication.failure.as_deref() {
        writeln!(output, "failure: {}", enum_text(&failure.code)?)?;
        writeln!(output, "failure phase: {}", enum_text(&failure.phase)?)?;
        writeln!(output, "retryable: {}", failure.retryable)?;
        if let Some(diagnostic) = failure.diagnostic.as_deref() {
            cli::write_publication_diagnostic(output, diagnostic, "  ")?;
        }
    }
    writeln!(output, "created: {}", publication.created_at)?;
    writeln!(output, "updated: {}", publication.updated_at)?;
    if let Some(started_at) = publication.started_at.as_deref() {
        writeln!(output, "started: {started_at}")?;
    }
    if let Some(terminal_at) = publication.terminal_at.as_deref() {
        writeln!(output, "terminal: {terminal_at}")?;
    }
    Ok(())
}

fn enum_text(value: &impl Serialize) -> anyhow::Result<String> {
    match serde_json::to_value(value).context("serialize Cloud publication field")? {
        serde_json::Value::String(value) => Ok(value),
        _ => Err(anyhow!(
            "Cloud publication field is not a contracted string"
        )),
    }
}

fn write_read_failure(
    context: &ReadOutputContext<'_>,
    failure: &PublicationFailure,
) -> anyhow::Result<ExitCode> {
    let (outcome, category, human, class) = match failure {
        PublicationFailure::Unauthenticated => (
            "unauthenticated",
            None,
            context
                .authentication
                .rejected_error(
                    "error: Cloud publication access requires sign-in\n\nSign in first:\n  useful account login",
                )
                .to_owned(),
            OutcomeClass::Unauthenticated,
        ),
        PublicationFailure::Forbidden => (
            "forbidden",
            None,
            "error: Cloud publication access is not permitted for this account\n\nAsk an organization owner to check your access."
                .to_owned(),
            OutcomeClass::Forbidden,
        ),
        PublicationFailure::InvalidInput => (
            "invalid_input",
            None,
            format!(
                "error: Cloud publication input rejected by {}\n\nCheck the organization, run, publication, limit, and cursor values, then try again.",
                context.deployment
            ),
            OutcomeClass::GeneralFailure,
        ),
        PublicationFailure::NotFound => (
            "not_found",
            None,
            "error: Cloud publication history not found or unavailable\n\nCheck the organization, run, and publication identifiers, then try again."
                .to_owned(),
            OutcomeClass::GeneralFailure,
        ),
        PublicationFailure::Unreachable(category) => (
            "unreachable",
            Some(category.as_str()),
            format!(
                "error: contact Cloud publication API at {}: {}\n\nTry again after network access is restored.",
                context.deployment,
                category.as_str()
            ),
            cli::unreachable_outcome_class(*category),
        ),
        PublicationFailure::Protocol { .. } => (
            "invalid_response",
            None,
            "error: Cloud publication API response does not match the public contract\n\nTry again later."
                .to_owned(),
            OutcomeClass::Protocol,
        ),
    };
    if context.json {
        cli::write_pretty_json(&cli::ObservationResult {
            schema_version: 1,
            deployment: context.deployment,
            outcome,
            organization_ref: context.organization,
            run_id: context.run_id,
            publication_id: context.publication_id,
            category,
        })
        .context("write Cloud publication failure")?;
    } else {
        writeln!(io::stderr().lock(), "{human}")?;
    }
    Ok(class.exit_code())
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PublicationResult<'a> {
    schema_version: u8,
    deployment: &'a str,
    outcome: &'static str,
    publication: &'a Publication,
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::collections::VecDeque;
    use std::time::Duration;

    use super::*;
    use crate::cli::observation_test_support::ControlledObservationClock as ControlledClock;

    struct ScriptedObservationApi {
        responses: RefCell<VecDeque<Result<Publication, PublicationFailure>>>,
        requests: RefCell<Vec<(String, String, String)>>,
    }

    impl ScriptedObservationApi {
        fn new(
            responses: impl IntoIterator<Item = Result<Publication, PublicationFailure>>,
        ) -> Self {
            Self {
                responses: RefCell::new(responses.into_iter().collect()),
                requests: RefCell::new(Vec::new()),
            }
        }
    }

    impl ScriptedObservationApi {
        fn get_publication(
            &self,
            organization: &str,
            run_id: &str,
            publication_id: &str,
        ) -> Result<Publication, PublicationFailure> {
            self.requests.borrow_mut().push((
                organization.to_owned(),
                run_id.to_owned(),
                publication_id.to_owned(),
            ));
            self.responses
                .borrow_mut()
                .pop_front()
                .expect("the polling scenario should provide another response")
        }
    }

    fn publication(state: PublicationState) -> Publication {
        Publication {
            state,
            ..Publication::default()
        }
    }

    fn observe(
        api: &ScriptedObservationApi,
        timeout: Option<Duration>,
        clock: &ControlledClock,
    ) -> Result<WaitObservation, PublicationFailure> {
        let reference = PublicationObservationReference {
            organization: "acme-research",
            run_id: "run_01k0z6r1w8f4jy2m7q9v3x5abc",
            publication_id: "pub_01k0z6r1w8f4jy2m7q9v3x5abc",
        };
        wait_for_terminal_publication(
            || {
                api.get_publication(
                    reference.organization,
                    reference.run_id,
                    reference.publication_id,
                )
            },
            PublicationFailure::retryable_observation,
            timeout,
            &crate::cli::BlockingObservationControl::new(),
            clock,
        )
    }

    #[test]
    fn wait_polls_queued_and_running_until_each_terminal_state() {
        for (terminal, expected) in [
            (
                PublicationState::Succeeded,
                TerminalPublicationState::Succeeded,
            ),
            (PublicationState::Failed, TerminalPublicationState::Failed),
        ] {
            let api = ScriptedObservationApi::new([
                Ok(publication(PublicationState::Queued)),
                Ok(publication(PublicationState::Running)),
                Ok(publication(terminal)),
            ]);
            let clock = ControlledClock::new(useful_support::monotonic_now());

            let result = observe(&api, None, &clock)
                .expect("the scripted publication should reach terminal state");

            assert!(matches!(
                result,
                WaitObservation::Terminal { state, .. } if state == expected
            ));
            assert_eq!(
                clock.into_sleeps(),
                vec![crate::cli::OBSERVATION_POLL_INTERVAL; 2]
            );
            assert_eq!(api.requests.into_inner().len(), 3);
        }
    }

    #[test]
    fn wait_timeout_uses_the_remaining_duration_without_an_extra_request() {
        let api = ScriptedObservationApi::new([
            Ok(publication(PublicationState::Queued)),
            Ok(publication(PublicationState::Running)),
            Ok(publication(PublicationState::Running)),
        ]);
        let clock = ControlledClock::new(useful_support::monotonic_now());

        let result = observe(&api, Some(Duration::from_secs(5)), &clock)
            .expect("timeout should be a local observation result");

        assert!(matches!(result, WaitObservation::TimedOut));
        clock.assert_timeout_schedule();
        assert_eq!(api.requests.into_inner().len(), 3);
    }

    #[test]
    fn wait_bounds_retryable_observation_failures() {
        let failure = PublicationFailure::Unreachable(useful_api::UnreachableCategory::Connection);
        let api = ScriptedObservationApi::new([Err(failure), Err(failure)]);
        let clock = ControlledClock::new(useful_support::monotonic_now());

        let result = observe(&api, None, &clock);

        assert_eq!(result.err(), Some(failure));
        clock.assert_single_poll();
        assert_eq!(api.requests.into_inner().len(), 2);
    }
}
