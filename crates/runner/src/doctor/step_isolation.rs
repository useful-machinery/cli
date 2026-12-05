use std::collections::BTreeMap;

use useful_execution::step_views_supported;

use super::{CheckDescriptor, DoctorCheck, Outcome, Status};

struct ProbeFailure {
    stage: &'static str,
    errno: Option<i32>,
}

pub(super) struct StepIsolationCheck {
    probe: fn() -> Result<(), ProbeFailure>,
}

impl StepIsolationCheck {
    pub(super) fn new() -> Self {
        Self {
            probe: || {
                step_views_supported().map_err(|error| ProbeFailure {
                    stage: error.stage(),
                    errno: error.raw_os_error(),
                })
            },
        }
    }
}

impl DoctorCheck for StepIsolationCheck {
    fn descriptor(&self) -> CheckDescriptor {
        CheckDescriptor {
            id: "execution.step-isolation",
            title: "Step isolation",
            default: false,
        }
    }

    fn run(&self) -> Outcome {
        match (self.probe)() {
            Ok(()) => Outcome {
                status: Status::Pass,
                code: "ok",
                message: "The host allows the runner to isolate steps.".to_owned(),
                details: BTreeMap::new(),
            },
            Err(failure) => {
                let mut details = BTreeMap::from([("stage".to_owned(), failure.stage.to_owned())]);
                if let Some(errno) = failure.errno {
                    details.insert("errno".to_owned(), errno.to_string());
                }
                Outcome::fail(
                    "step_isolation_unavailable",
                    failure_message(failure.stage),
                    details,
                )
            }
        }
    }
}

fn failure_message(stage: &str) -> &'static str {
    match stage {
        "platform" => "Step isolation requires Linux. Use a Linux runner host to isolate steps.",
        "effective_uid" => {
            "Step isolation requires a non-root account. Run the check and the runner under the same non-root account."
        }
        "unshare" => {
            "The host refused unprivileged namespaces. Check the Ubuntu kernel.apparmor_restrict_unprivileged_userns setting, \
             the container's seccomp profile, or the systemd unit's RestrictNamespaces setting."
        }
        "setgroups" | "uid_map" | "gid_map" => {
            "The host refused the runner account's namespace identity mapping. Check access to the identity maps under /proc/self."
        }
        "mount_propagation" => {
            "The host refused private mount propagation. Check the mount permissions of the runner service."
        }
        "mount_proc" => {
            "The host refused a fresh /proc mount. Check for service settings that cover parts of /proc, such as systemd's ProtectKernelTunables."
        }
        "no_new_privileges" => {
            "The host refused to block privilege gains for step programs. Check the service policy for PR_SET_NO_NEW_PRIVS."
        }
        _ => {
            "The step isolation probe did not complete. Check the failed stage in the report with --json."
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::{DoctorCheck as _, ProbeFailure, Status, StepIsolationCheck};

    #[test]
    fn a_refused_mount_reports_the_probe_stage_and_errno() {
        let check = StepIsolationCheck {
            probe: || {
                Err(ProbeFailure {
                    stage: "mount_proc",
                    errno: Some(libc::EPERM),
                })
            },
        };

        let outcome = check.run();
        assert_eq!(outcome.status, Status::Fail);
        assert_eq!(outcome.code, "step_isolation_unavailable");
        assert_eq!(
            outcome.details,
            BTreeMap::from([
                ("stage".to_owned(), "mount_proc".to_owned()),
                ("errno".to_owned(), libc::EPERM.to_string()),
            ]),
        );
    }
}
