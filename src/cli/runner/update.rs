//! `useful runner update`: changes a runner's pool, name or minimum priority.

use std::fmt::Write as _;

use anyhow::Context;
use clap::{ArgGroup, Args};
use useful_api::{RunnerFailure, RunnerRegistration};

use super::{
    CloudOptions, Deployment, ExitCode, OrgArgs, PoolArg, cloud, generate_idempotency_key,
};

pub(super) const ABOUT: &str = "Move, rename, or set the minimum priority of a runner registration";
pub(super) const AFTER_HELP: &str =
    "Eligibility:\n  The runner registration must be quiescent before moving it.";

#[derive(Debug, Args)]
#[command(group(ArgGroup::new("change").args(["pool", "name", "min_priority", "no_min_priority"]).required(true).multiple(true)))]
pub(super) struct Command {
    #[arg(value_name = "RUNNER", help = "Runner ID or exact name")]
    runner: String,

    #[arg(
        long,
        value_name = PoolArg::VALUE_NAME,
        help = "Move the runner to this pool, by runner pool ID or exact name"
    )]
    pool: Option<PoolArg>,

    #[arg(long, help = "Set the exact runner name")]
    name: Option<String>,

    #[arg(
        long,
        value_name = "PRIORITY",
        allow_negative_numbers = true,
        value_parser = clap::value_parser!(i32).range(-100..=100),
        help = "Set the runner's minimum priority from -100 to 100"
    )]
    min_priority: Option<i32>,

    #[arg(
        long,
        conflicts_with = "min_priority",
        help = "Clear the runner's minimum priority"
    )]
    no_min_priority: bool,

    #[command(flatten)]
    org: OrgArgs,

    #[command(flatten)]
    options: CloudOptions,
}

impl Command {
    pub(super) fn execute(self, deployment: &Deployment) -> super::super::CommandResult {
        let Self {
            runner,
            pool,
            name,
            min_priority,
            no_min_priority,
            org,
            options,
        } = self;
        let minimum_priority = if no_min_priority {
            Some(None)
        } else {
            min_priority.map(Some)
        };
        super::execute_in(org, options, deployment, |options, organization| {
            Update {
                deployment,
                options: &options,
                organization,
            }
            .send(&runner, pool.as_ref(), name.as_deref(), minimum_priority)
        })
    }
}

/// What `useful runner update` sends, once the organization it acts in is known.
struct Update<'a> {
    deployment: &'a Deployment,
    options: &'a CloudOptions,
    organization: &'a str,
}

impl Update<'_> {
    /// Resolves `runner` once and uses its ID for each change, since a rename invalidates the
    /// old name. Requests apply the pool, then the name, then the minimum priority under
    /// separate keys. `Some(None)` clears the priority and `None` omits the request.
    fn send(
        &self,
        runner: &str,
        pool: Option<&PoolArg>,
        name: Option<&str>,
        minimum_priority: Option<Option<i32>>,
    ) -> anyhow::Result<ExitCode> {
        let runner = match self.request(|api, _| api.get_registration(self.organization, runner))? {
            Ok(runner) => runner,
            Err(failure) => return self.write_failure(&failure),
        };
        let mut applied = Vec::with_capacity(3);
        let mut updated = None;
        if let Some(pool) = pool {
            match self.request(|api, key| {
                api.move_registration(self.organization, &runner.id, pool, key)
            })? {
                Ok(moved) => {
                    applied.push("pool");
                    updated = Some(moved);
                }
                Err(failure) => return self.write_failure(&failure),
            }
        }
        if let Some(name) = name {
            match self.request(|api, key| {
                api.rename_registration(self.organization, &runner.id, key, name)
            })? {
                Ok(renamed) => {
                    applied.push("name");
                    updated = Some(renamed);
                }
                Err(failure) => {
                    return self.write_change_failure(
                        &failure,
                        updated.as_ref(),
                        &applied,
                        Some(name),
                        minimum_priority,
                    );
                }
            }
        }
        if let Some(priority) = minimum_priority {
            match self.request(|api, key| {
                api.update_registration_minimum_priority(
                    self.organization,
                    &runner.id,
                    key,
                    priority,
                )
            })? {
                Ok(changed) => {
                    applied.push("minimumPriority");
                    updated = Some(changed);
                }
                Err(failure) => {
                    return self.write_change_failure(
                        &failure,
                        updated.as_ref(),
                        &applied,
                        None,
                        minimum_priority,
                    );
                }
            }
        }
        let Some(runner) = updated else {
            anyhow::bail!("runner update names no change");
        };
        cloud::write_runner_update(
            self.deployment.fingerprint().api_url(),
            &applied,
            &runner,
            self.options.json,
        )
    }

    /// Sends one request under a new key, which a refreshed sign-in resends unchanged.
    fn request<T>(
        &self,
        operation: impl Fn(&useful_api::RunnerApi, &str) -> Result<T, RunnerFailure>,
    ) -> anyhow::Result<Result<T, RunnerFailure>> {
        let key = generate_idempotency_key().context("generate runner update request identity")?;
        cloud::with_api(
            self.deployment,
            self.options.http.transport_policy(),
            &self.options.authentication,
            |api| operation(api, &key),
        )
    }

    fn write_failure(&self, failure: &RunnerFailure) -> anyhow::Result<ExitCode> {
        self.options.write_failure(self.deployment, failure)
    }

    fn write_change_failure(
        &self,
        failure: &RunnerFailure,
        updated: Option<&RunnerRegistration>,
        applied: &[&'static str],
        name: Option<&str>,
        minimum_priority: Option<Option<i32>>,
    ) -> anyhow::Result<ExitCode> {
        let Some(runner) = updated else {
            return self.write_failure(failure);
        };
        let mut retry = format!("useful runner update {}", shell_argument(&runner.id));
        if let Some(name) = name {
            write!(retry, " --name {}", shell_argument(name))?;
        }
        match minimum_priority {
            Some(Some(priority)) => write!(retry, " --min-priority {priority}")?,
            Some(None) => retry.push_str(" --no-min-priority"),
            None => {}
        }
        write!(retry, " --org {}", shell_argument(self.organization))?;
        let kept = format!(
            "Runner {} kept these changes: {}. Finish the update with:\n  {retry}",
            runner.id,
            applied.join(", ")
        );
        cloud::write_partial_failure(
            self.deployment.fingerprint().api_url(),
            failure,
            applied,
            runner,
            &kept,
            self.options.authentication.kind(),
            self.options.json,
        )
    }
}

fn shell_argument(value: &str) -> String {
    if !value.is_empty()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    {
        value.to_owned()
    } else {
        format!("'{}'", value.replace('\'', "'\\''"))
    }
}
