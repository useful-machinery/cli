//! The condition sources `useful workflow run resume` evaluates an `external` wait's rule
//! against: each `(source, event)` pair this CLI observes and how. Admission refuses an
//! `external` wait on any other pair. A `host` wait is evaluated by the execution crate's
//! host condition, from this process's environment. A `credential` wait can observe
//! the reported reset time passing or a credential becoming usable on the runner.

mod github;

use std::env;
use std::path::Path;
use std::sync::Arc;

use useful_execution::{
    ConditionError, ConditionSource, EnvironmentSnapshot, ExternalEvent, HOST_CHECK_BOUND,
    LocalRunDirectoryError, RECORDED_CONDITIONS, StepCredentialResolver, StepView, WaitRecord,
    observe_credential_condition, observe_host_condition,
};

type Observe = fn(&WaitRecord) -> Result<Vec<ExternalEvent>, ConditionError>;

/// The conditions this CLI evaluates: `github` / `pull_request.queue_settled`.
pub(super) struct Conditions {
    conditions: Vec<(&'static str, &'static str, Observe)>,
    step_credentials: Option<Arc<dyn StepCredentialResolver>>,
    step_view: Option<StepView>,
}

impl Default for Conditions {
    fn default() -> Self {
        Self {
            conditions: vec![(
                github::SOURCE,
                github::QUEUE_SETTLED,
                github::observe_queue_settled,
            )],
            step_credentials: useful_runner::step_credentials_from_environment(),
            step_view: StepView::from_environment(),
        }
    }
}

impl Conditions {
    /// The `(source, event)` pairs admission checks an `external` wait's rule against.
    pub(super) fn supported(&self) -> impl Iterator<Item = (&'static str, &'static str)> + '_ {
        self.conditions
            .iter()
            .map(|(source, event, _)| (*source, *event))
            .chain(RECORDED_CONDITIONS.iter().copied())
    }

    fn condition(&self, source: &str, event: &str) -> Option<Observe> {
        self.conditions
            .iter()
            .find(|(supported_source, supported_event, _)| {
                (*supported_source, *supported_event) == (source, event)
            })
            .map(|(_, _, observe)| *observe)
    }
}

impl ConditionSource for Conditions {
    fn supports(&self, source: &str, event: &str) -> bool {
        self.condition(source, event).is_some()
    }

    /// The events each of the rule's `event` names observes now, in the rule's order; a name
    /// this CLI does not evaluate is `wait_condition_unsupported`.
    fn observe(&self, wait: &WaitRecord) -> Result<Vec<ExternalEvent>, ConditionError> {
        let mut events = Vec::new();
        for event in &wait.rule.event {
            let observe =
                self.condition(&wait.rule.source, event)
                    .ok_or_else(|| ConditionError {
                        code: ConditionError::UNSUPPORTED,
                        message: format!(
                            "This CLI evaluates no condition for source {:?} and event {event:?}.",
                            wait.rule.source
                        ),
                    })?;
            events.extend(observe(wait)?);
        }
        Ok(events)
    }

    fn observe_host(
        &self,
        run_directory: &Path,
        wait: &WaitRecord,
    ) -> Result<Vec<ExternalEvent>, LocalRunDirectoryError> {
        observe_host_condition(
            run_directory,
            wait,
            &EnvironmentSnapshot::new(env::vars_os()).with_step_view(self.step_view.clone()),
            HOST_CHECK_BOUND,
        )
    }

    fn observe_credential(&self, run_id: &str, wait: &WaitRecord) -> Vec<ExternalEvent> {
        observe_credential_condition(
            run_id,
            wait,
            useful_support::utc_now(),
            self.step_credentials.as_deref(),
        )
    }
}
