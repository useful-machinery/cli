use std::io::{self, Write};
use std::path::{Path, PathBuf};

use clap::{ArgGroup, Args};

use crate::exit_code::{ExitCode, OutcomeClass};
use useful_execution::format_bytes;
use useful_human_auth::Deployment;
use useful_runner::RequestFailure;
use useful_runner::{AssignmentCounts, DiskReclaimCause, Operation, Response, StatusSnapshot};
use useful_support::utc_now;

use super::super::context::OrgArgs;
use super::super::{CommandFailure, CommandResult};
use super::{CloudOptions, cloud, execute_in, execute_in_cloud};

pub(super) const ABOUT: &str = "Show a runner registration, or this host's live runner";
pub(super) const AFTER_HELP: &str = "This host:\n  With no RUNNER, the command asks this host's live runner through its control socket\n  and prints what it is doing. It takes --config alone, makes no Cloud request and needs\n  no sign-in.";

// With a `RUNNER` this is the Cloud read of a registration in the organization in effect;
// with none it is the host's live runner, asked through the control socket alone, so the
// Cloud options need a `RUNNER` and `--config` refuses one.
#[derive(Debug, Args)]
#[command(group(
    ArgGroup::new("cloud_read")
        .args(["org", "api_key_file", "allow_insecure_http", "json"])
        .multiple(true)
        .requires("runner")
))]
pub(super) struct Command {
    #[arg(
        value_name = "RUNNER",
        help = "Runner ID or exact name; omitted, this host's live runner"
    )]
    runner: Option<String>,

    /// Read the control socket path from the closed runner operator
    /// configuration; the runner home under the useful home is the default, read
    /// without creating anything.
    #[arg(long, value_name = "PATH", conflicts_with = "runner")]
    config: Option<PathBuf>,

    #[command(flatten)]
    org: OrgArgs,

    #[command(flatten)]
    options: CloudOptions,
}

impl Command {
    pub(super) fn execute(self) -> CommandResult {
        let Self {
            runner,
            config,
            org,
            options,
        } = self;
        match runner {
            Some(runner) => execute_in_cloud(
                (runner, org, options),
                |(runner, org, options), deployment| {
                    show_registration(&runner, org, options, deployment)
                },
            ),
            None => show_live_runner(config.as_deref()),
        }
    }
}

fn show_registration(
    runner: &str,
    org: OrgArgs,
    options: CloudOptions,
    deployment: &Deployment,
) -> CommandResult {
    execute_in(org, options, deployment, |options, organization| {
        let result = cloud::with_api(
            deployment,
            options.http.transport_policy(),
            &options.authentication,
            |api| api.get_registration(organization, runner),
        )?;
        cloud::write_runner_show(
            deployment.fingerprint().api_url(),
            &result,
            options.authentication.kind(),
            options.json,
        )
    })
}

/// The host's live runner, asked through the control socket alone: no deployment is loaded
/// and no credential read.
fn show_live_runner(config: Option<&Path>) -> CommandResult {
    let socket_path = super::configured_control_socket_path(config)?;
    let response = useful_runner::request(&socket_path, Operation::Status).map_err(|error| {
        let outcome = match error {
            RequestFailure::NotReachable => OutcomeClass::Unreachable,
            RequestFailure::Protocol(_) => OutcomeClass::Protocol,
        };
        CommandFailure::for_outcome(anyhow::Error::new(error), outcome)
    })?;
    let Response::Status(status) = response else {
        return Err(CommandFailure::for_outcome(
            anyhow::anyhow!("Runner Serve control protocol is invalid"),
            OutcomeClass::Protocol,
        ));
    };
    write_status(&mut io::stdout().lock(), &status).map_err(anyhow::Error::new)?;
    Ok(ExitCode::Success)
}

fn write_status(output: &mut impl Write, status: &StatusSnapshot) -> io::Result<()> {
    writeln!(
        output,
        "process:        {}",
        enum_json(status.process_state)?
    )?;
    writeln!(output, "boot:           {}", status.boot_id)?;
    writeln!(
        output,
        "uptime:         {}",
        format_uptime(status.uptime_milliseconds)
    )?;
    if let Some(log_path) = &status.log_path {
        writeln!(output, "log:            {log_path}")?;
    }
    if let Some(disk) = &status.disk {
        writeln!(
            output,
            "disk:           {} free of {} at {}",
            format_bytes(disk.available_bytes),
            format_bytes(disk.total_bytes),
            disk.path
        )?;
        if disk.low {
            let minimum = format_bytes(disk.minimum_free_bytes);
            writeln!(output, "disk warning:   below the minimum of {minimum}")?;
            if let Some(cause) = disk.reclaim_short {
                let reason = match cause {
                    DiskReclaimCause::StepsRunning => {
                        "A step, finalizer, or recovery handler is still running."
                    }
                    DiskReclaimCause::NoBuildCaches => "No build caches are configured.",
                    DiskReclaimCause::CachesExhausted => {
                        "Build caches have no more files to remove."
                    }
                    DiskReclaimCause::ReclaimFailed => "The cache reclaim failed.",
                };
                writeln!(
                    output,
                    "disk reclaim:   held runs wait for {minimum} free before starting a command or agent step. {reason}"
                )?;
            }
        }
    }
    writeln!(
        output,
        "connection:     {}",
        enum_json(status.connection_state)?
    )?;
    if let Some(last_connected_at) = &status.last_connected_at {
        writeln!(output, "last connected: {last_connected_at}")?;
    }
    if let Some(credential_id) = &status.current_credential_id {
        writeln!(output, "credential:     {credential_id}")?;
    }
    if let Some(credential_id) = &status.pending_credential_id {
        writeln!(output, "pending:        {credential_id}")?;
    }
    if let Some(mode) = status.credential_mode {
        writeln!(output, "credential mode: {}", mode.as_str())?;
    }
    writeln!(
        output,
        "assignments:    {}",
        format_assignments(status.assignment_counts)?
    )?;
    for held in &status.held_runs {
        write!(
            output,
            "run:            {} · {}",
            held.run_id,
            enum_json(held.state)?
        )?;
        if let Some(since) = &held.waiting_for_cloud_since {
            write!(output, " · waiting for Cloud since {since}")?;
        }
        writeln!(output)?;
    }
    if let Some(failure) = status.last_connection_failure {
        writeln!(output, "last failure:   {}", enum_json(failure)?)?;
    }
    if let Some(readiness) = &status.agent_logins {
        super::sync::write_readiness(output, readiness, status.credential_mode, utc_now())?;
    }
    Ok(())
}

pub(super) fn enum_json(value: impl serde::Serialize) -> io::Result<String> {
    let value = serde_json::to_value(value)?;
    value
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| io::Error::other("Runner Serve control state is not a string"))
}

fn format_uptime(milliseconds: u64) -> String {
    let seconds = milliseconds / 1_000;
    let days = seconds / 86_400;
    let hours = seconds % 86_400 / 3_600;
    let minutes = seconds % 3_600 / 60;
    let remaining_seconds = seconds % 60;
    if days > 0 {
        format!("{days}d {hours}h")
    } else if hours > 0 {
        format!("{hours}h {minutes}m")
    } else if minutes > 0 {
        format!("{minutes}m {remaining_seconds}s")
    } else {
        format!("{remaining_seconds}s")
    }
}

fn format_assignments(counts: AssignmentCounts) -> io::Result<String> {
    let total = counts
        .total()
        .ok_or_else(|| io::Error::other("assignment count overflow"))?;
    let details = [
        ("preparing", counts.preparing),
        ("accepted", counts.accepted),
        ("running", counts.running),
        ("waiting", counts.waiting),
        ("finishing", counts.finishing),
        ("reporting", counts.reporting),
    ]
    .into_iter()
    .filter(|(_, count)| *count != 0)
    .map(|(state, count)| format!("{state}: {count}"))
    .collect::<Vec<_>>();
    if details.is_empty() {
        Ok(format!("{total} total"))
    } else {
        Ok(format!("{total} total ({})", details.join(", ")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use useful_runner::{ConnectionState, ProcessState};

    #[test]
    fn renders_idle_and_nonzero_assignment_counts() {
        assert_eq!(
            format_assignments(AssignmentCounts::default()).unwrap(),
            "0 total"
        );
        assert_eq!(
            format_assignments(AssignmentCounts {
                running: 1,
                ..AssignmentCounts::default()
            })
            .unwrap(),
            "1 total (running: 1)"
        );
    }

    #[test]
    fn status_rejects_unrepresentable_counts_and_states() {
        assert_eq!(
            format_assignments(AssignmentCounts {
                preparing: u64::MAX,
                running: 1,
                ..AssignmentCounts::default()
            })
            .unwrap_err()
            .kind(),
            io::ErrorKind::Other
        );
        struct Unserializable;
        impl serde::Serialize for Unserializable {
            fn serialize<S>(&self, _: S) -> Result<S::Ok, S::Error>
            where
                S: serde::Serializer,
            {
                Err(serde::ser::Error::custom("invalid state"))
            }
        }
        assert_eq!(
            enum_json(Unserializable).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[test]
    fn renders_the_closed_live_snapshot_without_absent_optional_fields() {
        let status = StatusSnapshot {
            process_state: ProcessState::Running,
            boot_id: "rbt_01k0z6r1w8f4jy2m7q9v3x5abc".to_owned(),
            uptime_milliseconds: 273_600_000,
            log_path: None,
            disk: None,
            connection_state: ConnectionState::Connected,
            last_connected_at: Some("2026-08-06T19:00:00Z".to_owned()),
            current_credential_id: Some("rrc_01k0z6r1w8f4jy2m7q9v3x5abc".to_owned()),
            credential_mode: None,
            pending_credential_id: None,
            assignment_counts: AssignmentCounts {
                running: 1,
                ..AssignmentCounts::default()
            },
            last_connection_failure: None,
            agent_logins: None,
            held_runs: Vec::new(),
        };
        let mut output = Vec::new();
        write_status(&mut output, &status).unwrap();
        let expected = [
            "process:        running\n",
            "boot:           rbt_01k0z6r1w8f4jy2m7q9v3x5abc\n",
            "uptime:         3d 4h\n",
            "connection:     connected\n",
            "last connected: 2026-08-06T19:00:00Z\n",
            "credential:     ",
            "rrc_01k0z6r1w8f4jy2m7q9v3x5abc",
            "\nassignments:    1 total (running: 1)\n",
        ]
        .concat();
        assert_eq!(String::from_utf8(output).unwrap(), expected);
    }

    // The log the process writes is shown directly after its uptime.
    #[test]
    fn renders_the_log_path_after_the_uptime() {
        let status = StatusSnapshot {
            process_state: ProcessState::Running,
            boot_id: "rbt_01k0z6r1w8f4jy2m7q9v3x5abc".to_owned(),
            uptime_milliseconds: 10_000,
            log_path: Some("/var/lib/runner/logs/runner.log".to_owned()),
            disk: None,
            connection_state: ConnectionState::Connecting,
            last_connected_at: None,
            current_credential_id: None,
            credential_mode: None,
            pending_credential_id: None,
            assignment_counts: AssignmentCounts::default(),
            last_connection_failure: None,
            agent_logins: None,
            held_runs: Vec::new(),
        };
        let mut output = Vec::new();
        write_status(&mut output, &status).unwrap();
        let output = String::from_utf8(output).unwrap();
        let lines = output.lines().collect::<Vec<_>>();
        let uptime = lines
            .iter()
            .position(|line| line.starts_with("uptime:"))
            .unwrap();
        assert_eq!(
            lines[uptime + 1],
            "log:            /var/lib/runner/logs/runner.log"
        );
        assert_eq!(
            lines.iter().filter(|line| line.starts_with("log:")).count(),
            1
        );
    }

    /// The lines `write_status` prints for a snapshot whose `disk` member is `disk`, with
    /// a log path, absent when `disk` is null.
    fn status_lines_with_disk(disk: serde_json::Value) -> Vec<String> {
        let mut status = serde_json::json!({
            "processState": "running",
            "bootId": "rbt_01k0z6r1w8f4jy2m7q9v3x5abc",
            "uptimeMilliseconds": 10_000,
            "logPath": "/var/lib/useful/runner/logs/runner.log",
            "connectionState": "connected",
            "assignmentCounts": {
                "preparing": 0, "accepted": 0, "running": 0, "finishing": 0, "reporting": 0
            }
        });
        if !disk.is_null() {
            status["disk"] = disk;
        }
        let status: StatusSnapshot = serde_json::from_value(status).unwrap();
        let mut output = Vec::new();
        write_status(&mut output, &status).unwrap();
        String::from_utf8(output)
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect()
    }

    fn disk_reading(available_bytes: u64, low: bool) -> serde_json::Value {
        serde_json::json!({
            "path": "/var/lib/useful/runner/work",
            "availableBytes": available_bytes,
            "totalBytes": 394_u64 << 30,
            "minimumFreeBytes": 5_u64 << 30,
            "low": low,
            "readAt": "2026-11-19T14:00:30Z"
        })
    }

    // The disk reading is shown directly after the log path, and a warning giving the
    // minimum directly after it while the disk is low; a snapshot without a reading
    // shows neither.
    #[test]
    fn renders_the_disk_reading_after_the_log_and_a_warning_while_it_is_low() {
        let log = |lines: &[String]| {
            lines
                .iter()
                .position(|line| line.starts_with("log:"))
                .unwrap()
        };
        let disk_line = "disk:           120 GiB free of 394 GiB at /var/lib/useful/runner/work";

        let ok = status_lines_with_disk(disk_reading(120 << 30, false));
        assert_eq!(ok[log(&ok) + 1], disk_line);
        assert!(!ok.iter().any(|line| line.starts_with("disk warning:")));

        let low = status_lines_with_disk(disk_reading(6_186_599, true));
        assert_eq!(
            low[log(&low) + 1],
            "disk:           5.9 MiB free of 394 GiB at /var/lib/useful/runner/work"
        );
        assert_eq!(
            low[log(&low) + 2],
            "disk warning:   below the minimum of 5.0 GiB"
        );
        assert!(!low.iter().any(|line| line.starts_with("disk reclaim:")));

        let none = status_lines_with_disk(serde_json::Value::Null);
        assert!(!none.iter().any(|line| line.starts_with("disk")));
    }

    #[test]
    fn renders_the_disk_reading_with_each_reclaim_shortfall_only_while_low() {
        let mut reclaim_lines = std::collections::BTreeSet::new();
        for cause in [
            "steps_running",
            "no_build_caches",
            "caches_exhausted",
            "reclaim_failed",
        ] {
            let mut reading = disk_reading(6_186_599, true);
            reading["reclaimShort"] = cause.into();
            let lines = status_lines_with_disk(reading);
            let warning = lines
                .iter()
                .position(|line| line.starts_with("disk warning:"))
                .unwrap();
            let reclaim = &lines[warning + 1];
            assert!(reclaim.starts_with("disk reclaim:"), "{cause}: {lines:?}");
            assert!(reclaim.contains("5.0 GiB"), "{cause}: {reclaim}");
            assert!(reclaim_lines.insert(reclaim.clone()), "{cause}: {reclaim}");
        }

        let mut reading = disk_reading(120 << 30, false);
        reading["reclaimShort"] = "steps_running".into();
        let healthy = status_lines_with_disk(reading);
        assert!(!healthy.iter().any(|line| {
            line.starts_with("disk warning:") || line.starts_with("disk reclaim:")
        }));
    }
}
