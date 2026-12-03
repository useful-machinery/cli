//! The provider's consent that makes an OAuth grant, which `useful account credential connect`
//! runs: it starts the session with one key, replayed once on a lost response, prints where to
//! approve it, opens that URL when asked to, and polls the session until it settles.

mod output;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use anyhow::Context;

use crate::exit_code::ExitCode;
use useful_api::{GrantFailure, GrantSession, OrganizationProviderCredentialAudience};
use useful_human_auth::Deployment;

use super::super::super::{ceremony_poll_interval, retry_delay, wait_for_poll};
use output::SessionView;

pub(in crate::cli) use output::{ConsentProvider, write_not_reconnected, write_refusal};

// The consent streams its start and its result, so its JSON is newline-delimited events.
pub(in crate::cli) type Options = super::super::super::CommonArgs<
    super::super::super::StreamingJson,
    super::super::super::NoAuthenticationArgs,
>;
type OperationControl = super::super::super::OperationControl<Recovery>;

const CONSENT_TIMEOUT: Duration = Duration::from_secs(900);

/// One consent to run.
pub(in crate::cli) struct Consent<'a> {
    pub(in crate::cli) provider: ConsentProvider<'a>,
    /// Whether to open the consent URL in this machine's browser.
    pub(in crate::cli) open: bool,
    pub(in crate::cli) no_wait: bool,
    pub(in crate::cli) timeout: Option<Duration>,
    pub(in crate::cli) options: Options,
}

struct Designation {
    organization: String,
    audience: OrganizationProviderCredentialAudience,
}

/// A consent as it runs, apart from the command that began it, so the provider's name and title
/// are its own: a served title is the deployment's text, not the CLI's.
struct Running {
    name: String,
    title: String,
    organization_id: Option<String>,
    designation: Option<Designation>,
    /// The grant `reconnect` named, when it started the consent.
    reconnects: Option<String>,
    open: bool,
    no_wait: bool,
    options: Options,
    /// The ID of the grant the settled consent made, once it settled with one.
    made: Arc<OnceLock<String>>,
}

impl Running {
    fn provider(&self) -> ConsentProvider<'_> {
        ConsentProvider {
            name: &self.name,
            title: &self.title,
            organization_id: self.organization_id.as_deref(),
            reconnects: self.reconnects.as_deref(),
        }
    }

    fn organization(&self) -> Option<&str> {
        self.designation
            .as_ref()
            .map(|value| value.organization.as_str())
    }

    fn view<'a>(&'a self, session: &'a GrantSession) -> SessionView<'a> {
        SessionView::new(session, self.provider(), self.organization())
    }

    fn check_result(&self, session: &GrantSession) -> Result<(), GrantFailure> {
        if self.designation.is_some()
            && session
                .result_credential
                .as_ref()
                .is_some_and(|result| self.reconnects.as_ref().is_some_and(|id| *id != result.id))
        {
            return Err(invalid());
        }
        Ok(())
    }

    /// Keeps the ID of the grant the settled consent `view` made, when it made one.
    fn settled(&self, view: &SessionView<'_>) {
        if let Some(id) = view.grant_id() {
            // A consent settles once, so the cell is empty here.
            let _ = self.made.set(id.to_owned());
        }
    }
}

/// The consent this invocation started, once its session is known.
#[derive(Clone)]
struct Recovery {
    session: Option<String>,
}

/// How a consent ended: its exit status, whether the deployment answered that it does not
/// serve the provider, which a command that runs several consents passes over, and the ID of
/// the grant it made when it settled with one, which `reconnect` compares with the grant it
/// names.
pub(super) struct Ended {
    pub(super) code: ExitCode,
    pub(super) unavailable: bool,
    pub(super) grant: Option<String>,
}

impl Consent<'_> {
    pub(super) fn run_to_end(
        self,
        deployment: &Deployment,
    ) -> Result<Ended, super::super::super::CommandFailure> {
        self.run(deployment, None)
    }

    /// Runs the same consent as an owner designating the organization as credential holder.
    pub(in crate::cli) fn run_designated(
        self,
        deployment: &Deployment,
        organization: &str,
        audience: OrganizationProviderCredentialAudience,
    ) -> super::super::super::CommandResult {
        self.run(
            deployment,
            Some(Designation {
                organization: organization.to_owned(),
                audience,
            }),
        )
        .map(|ended| ended.code)
    }

    fn run(
        self,
        deployment: &Deployment,
        designation: Option<Designation>,
    ) -> Result<Ended, super::super::super::CommandFailure> {
        let unavailable = Arc::new(AtomicBool::new(false));
        let answered_unavailable = Arc::clone(&unavailable);
        let key = useful_support::generate_idempotency_key()
            .context("generate OAuth credential consent request key")?;
        let timeout = (!self.no_wait).then(|| self.timeout.unwrap_or(CONSENT_TIMEOUT));
        let made = Arc::new(OnceLock::new());
        let consent = Running {
            name: self.provider.name.to_owned(),
            title: self.provider.title.to_owned(),
            organization_id: self.provider.organization_id.map(str::to_owned),
            reconnects: self.provider.reconnects.map(str::to_owned),
            designation,
            open: self.open,
            no_wait: self.no_wait,
            options: self.options,
            made: Arc::clone(&made),
        };
        let deployment = deployment.clone();
        let json = consent.options.json;
        let signal_deployment = deployment.fingerprint().api_url().to_owned();
        let timeout_deployment = signal_deployment.clone();
        let signal_organization = consent.organization().map(str::to_owned);
        let timeout_organization = signal_organization.clone();
        let code = super::super::super::execute_mutation_with_signals_and_deferred_timeout(
            "OAuth credential consent",
            Recovery { session: None },
            timeout,
            move |control, timeout_start| {
                if !control.begin_dispatch() {
                    return Ok(ExitCode::Interrupted);
                }
                let result = with_api(&deployment, &consent.options, |api| {
                    // A lost response may have started the consent. Replay only this key, once.
                    let start = || match &consent.designation {
                        Some(designation) => api.start_designated(
                            &designation.organization,
                            &consent.name,
                            consent.organization_id.as_deref(),
                            designation.audience,
                            &key,
                        ),
                        None => api.start(&consent.name, consent.organization_id.as_deref(), &key),
                    };
                    let session = match start() {
                        Err(GrantFailure::Unreachable { .. }) => start(),
                        result => result,
                    }?;
                    consent.check_result(&session)?;
                    Ok(session)
                })?;
                let api_url = deployment.fingerprint().api_url();
                let session = match result {
                    Ok(session) => session,
                    Err(failure) => {
                        if matches!(failure, GrantFailure::ProviderUnavailable) {
                            answered_unavailable.store(true, Ordering::Relaxed);
                        }
                        return finish(control, || {
                            output::write_consent_failure(
                                api_url,
                                consent.provider(),
                                consent.organization(),
                                None,
                                &failure,
                                json,
                            )
                        });
                    }
                };
                if !control.update_recovery(Recovery {
                    session: Some(session.id.clone()),
                }) {
                    return Ok(ExitCode::Interrupted);
                }
                let view = consent.view(&session);
                if !view.is_pending() {
                    consent.settled(&view);
                    return finish(control, || view.write_result(api_url, false, json));
                }
                // The URL is printed first, so a browser that does not open loses nothing, and
                // the browser is only started, so the wait below does not wait on it either.
                let show = || {
                    let code = view.write_pending(api_url, json)?;
                    if let Some(url) = view.authorization_url().filter(|_| consent.open) {
                        super::browser::open(url);
                    }
                    Ok(code)
                };
                if consent.no_wait {
                    return finish(control, show);
                }
                if control.is_cancelled() {
                    return Ok(ExitCode::Interrupted);
                }
                show()?;
                timeout_start.start();
                observe(&deployment, &consent, &session, control)
            },
            move |signal, snapshot| {
                if !snapshot.dispatched {
                    return Ok(signal);
                }
                stopped(
                    &signal_deployment,
                    signal_organization.as_deref(),
                    &snapshot.recovery,
                    signal,
                    json,
                )
            },
            move |snapshot| {
                stopped(
                    &timeout_deployment,
                    timeout_organization.as_deref(),
                    &snapshot.recovery,
                    ExitCode::GeneralFailure,
                    json,
                )
            },
        )?;
        Ok(Ended {
            code,
            unavailable: unavailable.load(Ordering::Relaxed),
            grant: made.get().cloned(),
        })
    }
}

/// Runs `f` against the grant API with the signed-in human session, refreshing a rejected
/// session once.
fn with_api<T>(
    deployment: &Deployment,
    options: &Options,
    f: impl FnMut(&useful_api::GrantApi) -> Result<T, GrantFailure>,
) -> anyhow::Result<Result<T, GrantFailure>> {
    super::super::super::with_human_session_api(deployment, options.http.transport_policy(), f)
}

/// Polls the consent until it settles; a pending answer keeps polling at the consent cadence
/// and a rate-limited one waits out the server's `Retry-After`.
fn observe(
    deployment: &Deployment,
    consent: &Running,
    initial: &GrantSession,
    control: &OperationControl,
) -> super::super::super::CommandResult {
    let id = &initial.id;
    let api_url = deployment.fingerprint().api_url();
    let json = consent.options.json;
    let mut next = ceremony_poll_interval();
    loop {
        if !wait_for_poll(control, next, &super::super::super::SystemObservationClock) {
            return Ok(ExitCode::Interrupted);
        }
        let observed = with_api(deployment, &consent.options, |api| {
            let session = api.session(id)?;
            if session.organization_id != consent.organization_id
                || (consent.designation.is_some()
                    && (session.designated_organization_id != initial.designated_organization_id
                        || session.audience != initial.audience
                        || session.provider != initial.provider))
            {
                return Err(invalid());
            }
            consent.check_result(&session)?;
            Ok(session)
        })?;
        match observed {
            Ok(session) if consent.view(&session).is_pending() => {
                next = ceremony_poll_interval();
            }
            Ok(session) => {
                let view = consent.view(&session);
                consent.settled(&view);
                return finish(control, || view.write_result(api_url, true, json));
            }
            Err(GrantFailure::RateLimited { retry_after }) => next = retry_delay(retry_after),
            Err(failure) => {
                return finish(control, || {
                    output::write_consent_failure(
                        api_url,
                        consent.provider(),
                        consent.organization(),
                        Some(id),
                        &failure,
                        json,
                    )
                });
            }
        }
    }
}

const fn invalid() -> GrantFailure {
    GrantFailure::InvalidResponse {
        credential_rejected: false,
    }
}

fn finish(
    control: &OperationControl,
    output: impl FnOnce() -> anyhow::Result<ExitCode>,
) -> super::super::super::CommandResult {
    super::super::super::complete_operation(control, || output().map_err(Into::into))
}

fn stopped(
    deployment: &str,
    organization: Option<&str>,
    recovery: &Recovery,
    signal: ExitCode,
    json: bool,
) -> super::super::super::CommandResult {
    let outcome = if signal == ExitCode::GeneralFailure {
        "timed_out"
    } else {
        "observation_stopped"
    };
    output::write_consent_stopped(
        deployment,
        organization,
        recovery.session.as_deref(),
        outcome,
        json,
    )?;
    Ok(signal)
}
