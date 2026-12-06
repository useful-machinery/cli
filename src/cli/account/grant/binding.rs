//! Delivery, reports and removal of native credentials.

use std::io::{self, Write};

use serde::Serialize;
use useful_api::{AgentLoginReportState, GrantReport, GrantRunnerRemoval};

use super::projection::GrantRunner;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct ExchangeView<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    delivery: Option<DeliveryView<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    report: Option<ReportView<'a>>,
    #[serde(flatten)]
    last_use: Option<LastUseView<'a>>,
}

/// Removal of a native credential from one runner and the stop requested of its run.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct RunnerRemovalView<'a> {
    runner_id: &'a str,
    ended_at: &'a str,
    removal: RemovalView<'a>,
    #[serde(skip_serializing_if = "Option::is_none")]
    stop: Option<StopView<'a>>,
}

/// The graceful cancellation Cloud requested of the run the runner was serving.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(in crate::cli) struct StopView<'a> {
    run_id: &'a str,
    cancellation_request_id: &'a str,
    requested_at: &'a str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(in crate::cli) struct RemovalView<'a> {
    state: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    confirmed_at: Option<&'a str>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DeliveryView<'a> {
    generation: i64,
    delivered_at: &'a str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ReportView<'a> {
    state: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    generation: Option<i64>,
    #[serde(flatten)]
    last_use: Option<LastUseView<'a>>,
    reported_at: &'a str,
}

/// The last use the runner reported, its time and its reset when known.
#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "camelCase")]
struct LastUseView<'a> {
    last_use: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    last_use_at: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    resets_at: Option<&'a str>,
}

/// The runner removals as read from a native credential.
pub(super) fn runner_removals(ended: &[GrantRunnerRemoval]) -> Vec<RunnerRemovalView<'_>> {
    ended.iter().map(RunnerRemovalView::new).collect()
}

impl<'a> RunnerRemovalView<'a> {
    pub(super) fn new(ended: &'a GrantRunnerRemoval) -> Self {
        Self {
            runner_id: &ended.runner_id,
            ended_at: &ended.ended_at,
            removal: RemovalView {
                state: ended.removal.state.as_str(),
                confirmed_at: ended.removal.confirmed_at.as_deref(),
            },
            stop: ended.stop.as_deref().map(|stop| StopView {
                run_id: &stop.run_id,
                cancellation_request_id: &stop.cancellation_request_id,
                requested_at: &stop.requested_at,
            }),
        }
    }

    pub(super) fn write_human(&self, output: &mut impl Write) -> io::Result<()> {
        writeln!(output, "  runner: {}", self.runner_id)?;
        writeln!(output, "    ended: {}", self.ended_at)?;
        self.write_outcome(output, "    ")
    }

    /// The runner's removal state and the stop requested there, if any.
    pub(in crate::cli) fn write_outcome(
        &self,
        output: &mut impl Write,
        indent: &str,
    ) -> io::Result<()> {
        self.removal.write_human(output, indent)?;
        match &self.stop {
            Some(stop) => stop.write_human(output, indent),
            None => Ok(()),
        }
    }
}

impl StopView<'_> {
    pub(in crate::cli) fn write_human(
        &self,
        output: &mut impl Write,
        indent: &str,
    ) -> io::Result<()> {
        writeln!(
            output,
            "{indent}stop: run {} asked to stop at {} (cancellation request {})",
            self.run_id, self.requested_at, self.cancellation_request_id
        )
    }
}

impl RemovalView<'_> {
    pub(in crate::cli) fn write_human(
        &self,
        output: &mut impl Write,
        indent: &str,
    ) -> io::Result<()> {
        match self.confirmed_at {
            Some(confirmed_at) => {
                writeln!(output, "{indent}removal: {} at {confirmed_at}", self.state)
            }
            None => writeln!(output, "{indent}removal: {}", self.state),
        }
    }
}

impl<'a> ExchangeView<'a> {
    fn new(delivery: Option<(i64, &'a str)>, report: Option<&'a GrantReport>) -> Self {
        Self {
            delivery: delivery.map(|(generation, delivered_at)| DeliveryView {
                generation,
                delivered_at,
            }),
            report: report.map(|report| ReportView {
                state: report_state(report.state),
                generation: report.generation,
                last_use: report.last_use.map(|last_use| LastUseView {
                    last_use: last_use.as_str(),
                    last_use_at: report.last_use_at.as_deref(),
                    resets_at: report.resets_at.as_deref(),
                }),
                reported_at: &report.reported_at,
            }),
            last_use: None,
        }
    }

    pub(super) fn credential(binding: &GrantRunner<'a>) -> Self {
        let mut exchange = Self::new(binding.delivery, binding.report);
        exchange.last_use = exchange
            .report
            .as_ref()
            .and_then(|report| report.last_use)
            // The credential already projects its reset time at the top level.
            .map(|last_use| LastUseView {
                resets_at: None,
                ..last_use
            });
        exchange
    }

    /// What was last delivered to the runner and what it last reported.
    pub(super) fn write_human(
        &self,
        output: &mut impl Write,
        indent: &str,
        detailed: bool,
    ) -> io::Result<()> {
        if !detailed {
            return self
                .last_use
                .map_or(Ok(()), |last_use| last_use.write_human(output, indent));
        }
        match &self.delivery {
            Some(delivery) => writeln!(
                output,
                "{indent}delivered: generation {} at {}",
                delivery.generation, delivery.delivered_at
            )?,
            None => writeln!(output, "{indent}delivered: never")?,
        }
        match &self.report {
            Some(ReportView {
                state,
                generation: Some(generation),
                reported_at,
                ..
            }) => writeln!(
                output,
                "{indent}reported: {state}, generation {generation} at {reported_at}"
            )?,
            Some(ReportView {
                state,
                generation: None,
                reported_at,
                ..
            }) => writeln!(output, "{indent}reported: {state} at {reported_at}")?,
            None => writeln!(output, "{indent}reported: never")?,
        }
        match self.report.as_ref().and_then(|report| report.last_use) {
            Some(last_use) => last_use.write_human(output, indent),
            None => Ok(()),
        }
    }
}

impl LastUseView<'_> {
    fn write_human(&self, output: &mut impl Write, indent: &str) -> io::Result<()> {
        match self.last_use_at {
            Some(last_use_at) => {
                writeln!(
                    output,
                    "{indent}last use: {} at {last_use_at}",
                    self.last_use
                )
            }
            None => writeln!(output, "{indent}last use: {}", self.last_use),
        }
    }
}

const fn report_state(state: AgentLoginReportState) -> &'static str {
    match state {
        AgentLoginReportState::CredentialReportStateDelivered => "delivered",
        AgentLoginReportState::CredentialReportStateNotAuthorized => "not_authorized",
        AgentLoginReportState::CredentialReportStateRevoked => "revoked",
        AgentLoginReportState::CredentialReportStateForeignLogin => "foreign_login",
        AgentLoginReportState::CredentialReportStateUnsupportedTarget => "unsupported_target",
        AgentLoginReportState::CredentialReportStateStaleGeneration => "stale_generation",
        AgentLoginReportState::CredentialReportStateCloudUnavailable => "cloud_unavailable",
        AgentLoginReportState::CredentialReportStateInstallFailed => "install_failed",
    }
}

/// What a runner's removal state says, and no more.
pub(in crate::cli) fn write_removal_note(output: &mut impl Write) -> io::Result<()> {
    writeln!(
        output,
        "\nA runner whose removal is confirmed has removed the copy it kept; one still pending has not \
         yet confirmed. A confirmation covers only that copy: a step that ran there while the login \
         was installed could have copied it."
    )
}

/// What a stop is, and how to follow it with a command the CLI has.
pub(in crate::cli) fn write_stop_note(output: &mut impl Write) -> io::Result<()> {
    writeln!(
        output,
        "\nEach run asked to stop was sent a graceful cancellation request, whichever member started \
         it. To wait for a run's cancellation to settle:\n  useful workflow run cancel RUN --wait"
    )
}

/// Each runner whose copy of the revoked credential is being removed.
pub(super) fn write_revoked_runners(
    output: &mut impl Write,
    removals: &[RunnerRemovalView<'_>],
) -> io::Result<()> {
    writeln!(output, "\nremovals: {}", removals.len())?;
    for removal in removals {
        removal.write_human(output)?;
    }
    write_removal_note(output)?;
    if removals.iter().any(|removal| removal.stop.is_some()) {
        write_stop_note(output)?;
    }
    Ok(())
}

/// That revoking a native grant in Cloud leaves its session at the provider.
pub(in crate::cli) fn write_session_note(output: &mut impl Write) -> io::Result<()> {
    writeln!(
        output,
        "\nThis does not end the session at the provider. To end it, sign out of the coding agent there."
    )
}
