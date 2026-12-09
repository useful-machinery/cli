//! The member's coding agent sign-in on a runner. Cloud relays sealed codes to the runner.

use std::io::{self, IsTerminal, Write};
use std::sync::{Arc, Mutex};

use anyhow::Context;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::termios::{
    LocalModes, OptionalActions, QueueSelector, Termios, tcflush, tcgetattr, tcsetattr,
};
use serde_json::json;
use useful_api::{
    MemberGrantApi, MemberGrantFailure, RunnerSignIn, RunnerSignInMethod, RunnerSignInProvider,
    RunnerSignInRefusal, RunnerSignInSession, RunnerSignInSessionState as State,
};
use useful_human_auth::Deployment;
use zeroize::Zeroizing;

use crate::cli::paging::every_page;
use crate::cli::secret_file::one_line;
use crate::cli::{
    ApiFailureReport, CommandResult, OperationControl, StopSignal, SystemObservationClock,
    ceremony_poll_interval, execute_mutation_with_signal_cleanup, retry_delay, wait_for_poll,
    write_json_line,
};
use crate::exit_code::{ExitCode, OutcomeClass};

use super::{browser, create::Flow, output, replayed, runner_choice};

pub(super) const CONNECT: &str = "useful account credential connect claude_code --runner RUNNER";
pub(super) const PASTE_HELP: &str = "Sign in to Codex by pasting the browser redirect address";
const MAX_CODE_BYTES: usize = 2_000;
type Control = OperationControl<Option<String>>;

pub(super) const fn method(
    provider: RunnerSignInProvider,
    console: bool,
    paste: bool,
) -> RunnerSignInMethod {
    match provider {
        RunnerSignInProvider::ClaudeCode if console => RunnerSignInMethod::Console,
        RunnerSignInProvider::ClaudeCode => RunnerSignInMethod::Claudeai,
        RunnerSignInProvider::Codex if paste => RunnerSignInMethod::Browser,
        RunnerSignInProvider::Codex => RunnerSignInMethod::DeviceCode,
    }
}

fn agent_name(provider: RunnerSignInProvider) -> &'static str {
    match provider {
        RunnerSignInProvider::ClaudeCode => "Claude Code",
        RunnerSignInProvider::Codex => "Codex",
    }
}

pub(super) fn connect(
    deployment: &Deployment,
    flow: &Flow<'_>,
    runner: &str,
    provider: RunnerSignInProvider,
) -> CommandResult {
    let policy = crate::cli::HttpOptions {
        allow_insecure_http: flow.allow_insecure_http,
    }
    .transport_policy();
    let runner_id = match runner_choice::resolve(
        deployment,
        flow.json,
        output::Family::Events,
        runner,
        || match flow.organization {
            Some(org) => runner_choice::in_organization(deployment, policy, org),
            None => runner_choice::in_active_organizations(deployment, policy),
        },
        |id| format!("useful account credential connect {provider} --runner {id}"),
    )? {
        Ok(found) => found.id,
        Err(code) => return Ok(code),
    };
    let output = Events {
        deployment: deployment.fingerprint().api_url().to_owned(),
        runner: runner_id.clone(),
        provider,
        json: flow.json,
    };
    let held = match flow.with_api(deployment, every_sign_in)? {
        Ok(sign_ins) => sign_ins.into_iter().find(|sign_in| {
            sign_in.runner_id == runner_id
                && sign_in.provider == provider
                && sign_in.ended_at.is_none()
        }),
        Err(failure) => return Ok(output.failure(None, &failure)?),
    };
    if let Some(held) = held {
        let reconnect = format!("useful account credential reconnect {provider} --runner {runner}");
        if output.json {
            let mut event = output.event(None, "already_signed_in");
            event["signInId"] = json!(held.id);
            event["reconnect"] = json!(reconnect);
            write_json_line(&event).context("write sign-in event")?;
        } else {
            writeln!(
                io::stderr().lock(),
                "error: you already have a {} sign-in {} on {}\n\nSign in again:\n  {reconnect}",
                agent_name(provider),
                held.id,
                held.runner_name
            )
            .context("write sign-in refusal")?;
        }
        return Ok(ExitCode::UsageError);
    }
    run(deployment, flow, runner_id, provider)
}

pub(super) fn every_sign_in(api: &MemberGrantApi) -> Result<Vec<RunnerSignIn>, MemberGrantFailure> {
    every_page(invalid(), |cursor| {
        api.list_runner_sign_ins(Some(200), cursor)
            .map(|page| (page.items, page.next_cursor))
    })
}

pub(super) fn run(
    deployment: &Deployment,
    flow: &Flow<'_>,
    runner: String,
    provider: RunnerSignInProvider,
) -> CommandResult {
    run_ceremony(deployment, flow, runner, provider, None)
}

pub(super) fn reconnect(
    deployment: &Deployment,
    flow: &Flow<'_>,
    sign_in: RunnerSignIn,
) -> CommandResult {
    if sign_in.ended_at.is_some() {
        let events = Events {
            deployment: deployment.fingerprint().api_url().to_owned(),
            runner: sign_in.runner_id.clone(),
            provider: sign_in.provider,
            json: flow.json,
        };
        return Ok(events
            .refuse_ended_sign_in(&sign_in)
            .context("write sign-in refusal")?);
    }
    run_ceremony(
        deployment,
        flow,
        sign_in.runner_id,
        sign_in.provider,
        Some(Renewing {
            id: sign_in.id,
            generation: sign_in.generation,
        }),
    )
}

struct Renewing {
    id: String,
    generation: i64,
}

fn run_ceremony(
    deployment: &Deployment,
    flow: &Flow<'_>,
    runner: String,
    provider: RunnerSignInProvider,
    renewing: Option<Renewing>,
) -> CommandResult {
    let key = useful_support::generate_idempotency_key().context("generate sign-in request key")?;
    let method = method(provider, flow.console, flow.paste);
    let sso = provider == RunnerSignInProvider::ClaudeCode && flow.sso;
    let label = match provider {
        RunnerSignInProvider::ClaudeCode => "Claude Code sign-in",
        RunnerSignInProvider::Codex => "Codex sign-in",
    };
    let events = Events {
        deployment: deployment.fingerprint().api_url().to_owned(),
        runner,
        provider,
        json: flow.json,
    };
    let flow = Flow {
        allow_insecure_http: flow.allow_insecure_http,
        ..Flow::default()
    };
    let deployment = deployment.clone();
    let abandoned_events = events.clone();
    let prompt = Arc::new(Prompt::default());
    let abandoned_prompt = Arc::clone(&prompt);
    execute_mutation_with_signal_cleanup(
        label,
        None,
        move |control, stop| {
            let ceremony = Ceremony {
                deployment,
                flow,
                events,
                key,
                prompt,
                renewing,
            };
            ceremony.run(control, stop, method, sso)
        },
        move |signal, session| {
            abandoned_prompt.restore(true);
            Ok(abandoned_events.stopped(session.as_deref(), signal)?)
        },
    )
}

struct Ceremony {
    deployment: Deployment,
    flow: Flow<'static>,
    events: Events,
    key: String,
    prompt: Arc<Prompt>,
    renewing: Option<Renewing>,
}

impl Ceremony {
    fn with_api<T>(
        &self,
        operation: impl FnMut(&MemberGrantApi) -> Result<T, MemberGrantFailure>,
    ) -> anyhow::Result<Result<T, MemberGrantFailure>> {
        self.flow.with_api(&self.deployment, operation)
    }

    fn run(
        &self,
        control: &Control,
        stop: &StopSignal,
        method: RunnerSignInMethod,
        sso: bool,
    ) -> CommandResult {
        if !control.begin_dispatch() {
            return Ok(stop.exit_code());
        }
        let started = self.with_api(|api| {
            replayed(|| {
                api.create_runner_sign_in_session(
                    &self.events.runner,
                    self.events.provider,
                    method,
                    sso.then_some(true),
                    &self.key,
                )
            })
        })?;
        let mut session = match started {
            Ok(session) => session,
            Err(_) if control.is_cancelled() => {
                return Ok(self.events.stopped(None, stop.exit_code())?);
            }
            Err(failure) => return Ok(self.events.failure(None, &failure)?),
        };
        let exchanged = if control.update_recovery(Some(session.id.clone())) {
            self.exchange(&mut session, control)
        } else {
            Ok(Ok(()))
        };
        if !control.begin_completion() {
            let _ = self.cancel(&session);
            return Ok(self.events.stopped(Some(&session.id), stop.exit_code())?);
        }
        if matches!(
            exchanged,
            Ok(Err(
                ExchangeFailure::CodeMissing | ExchangeFailure::AddressInvalid
            ))
        ) && let Some(ended) = self.cancel(&session)
            && ended.state == State::Completed
        {
            return self.completed(&ended);
        }
        match exchanged {
            Ok(Ok(())) if session.state == State::Completed => self.completed(&session),
            Ok(Ok(())) => Ok(self.events.ended(&session)?),
            Ok(Err(ExchangeFailure::CodeMissing)) => Ok(self.events.result(
                Some(&session.id),
                "code_missing",
                None,
                None,
                if method == RunnerSignInMethod::Browser {
                    "Enter one line containing the browser redirect address."
                } else {
                    "Enter one line containing the authorization code."
                },
                ExitCode::GeneralFailure,
            )?),
            Ok(Err(ExchangeFailure::AddressInvalid)) => Ok(self
                .events
                .address_invalid(&session.id)
                .context("write redirect address refusal")?),
            Ok(Err(ExchangeFailure::Api(failure))) => {
                let _ = self.cancel(&session);
                Ok(self.events.failure(Some(&session.id), &failure)?)
            }
            Err(error) => {
                let _ = self.cancel(&session);
                Err(error.into())
            }
        }
    }

    fn exchange(
        &self,
        session: &mut RunnerSignInSession,
        control: &Control,
    ) -> anyhow::Result<Result<(), ExchangeFailure>> {
        let mut prompted_for_approval = false;
        while open(session.state) && !control.is_cancelled() {
            if session.state == State::AwaitingApproval && !prompted_for_approval {
                let (Some(address), Some(code)) = (&session.authorization_url, &session.user_code)
                else {
                    return Ok(Err(invalid().into()));
                };
                let opened = self.can_open(address);
                self.events
                    .awaiting_approval(session, address, code, opened)?;
                if opened {
                    browser::open(address);
                }
                prompted_for_approval = true;
            }
            let observed = if session.state == State::AwaitingCode {
                self.submit(session, control)?
            } else {
                self.observe(session, control)?
            };
            let next = match observed {
                Ok(Some(next)) => next,
                Ok(None) => return Ok(Ok(())),
                Err(failure) => return Ok(Err(failure)),
            };
            *session = next;
        }
        Ok(Ok(()))
    }

    fn can_open(&self, address: &str) -> bool {
        provider_address(self.events.provider, address)
            && browser::available(|name| std::env::var_os(name))
    }

    fn observe(
        &self,
        session: &RunnerSignInSession,
        control: &Control,
    ) -> anyhow::Result<Observation> {
        let mut delay = ceremony_poll_interval();
        while wait_for_poll(control, delay, &SystemObservationClock) {
            match self.with_api(|api| api.get_runner_sign_in_session(&session.id))? {
                Err(MemberGrantFailure::RateLimited { retry_after }) => {
                    delay = retry_delay(retry_after)
                }
                result => return Ok(checked(session, result)),
            }
        }
        Ok(Ok(None))
    }

    fn submit(
        &self,
        session: &RunnerSignInSession,
        control: &Control,
    ) -> anyhow::Result<Observation> {
        let (Some(address), Some(key)) = (&session.authorization_url, &session.runner_public_key)
        else {
            return Ok(Err(invalid().into()));
        };
        let Some(public) = STANDARD
            .decode(key)
            .ok()
            .and_then(|bytes| bytes.try_into().ok())
        else {
            return Ok(Err(invalid().into()));
        };
        let opened = self.can_open(address);
        let paste = session.method == RunnerSignInMethod::Browser;
        self.events
            .awaiting_code(&session.id, address, opened, paste)?;
        if opened {
            browser::open(address);
        }
        let code = self.prompt.read(control, paste);
        if control.is_cancelled() {
            return Ok(Ok(None));
        }
        let Ok(code) = code else {
            return Ok(Err(ExchangeFailure::CodeMissing));
        };
        if paste && !codex_callback_address(&code) {
            return Ok(Err(ExchangeFailure::AddressInvalid));
        }
        let Ok(sealed) = useful_runner::seal_sign_in_code(&public, &session.id, &code) else {
            return Ok(Err(invalid().into()));
        };
        drop(code);
        if control.is_cancelled() {
            return Ok(Ok(None));
        }
        let key = format!("{}.code", self.key);
        let submitted = self.with_api(|api| {
            replayed(|| api.submit_runner_sign_in_code(&session.id, &sealed, &key))
        })?;
        let submitted = match submitted {
            // Cloud refuses a code for a session that ended while the member fetched it. The
            // session's own ending says why, where the refusal says only that it conflicts.
            Err(MemberGrantFailure::RunnerSignInRefused(RunnerSignInRefusal::SessionConflict)) => {
                match self.with_api(|api| api.get_runner_sign_in_session(&session.id))? {
                    Ok(ended) if !open(ended.state) => Ok(ended),
                    _ => submitted,
                }
            }
            submitted => submitted,
        };
        let submitted = submitted.and_then(|next| {
            if matches!(next.state, State::Starting | State::AwaitingCode) {
                Err(invalid())
            } else {
                Ok(next)
            }
        });
        Ok(checked(session, submitted))
    }

    fn cancel(&self, session: &RunnerSignInSession) -> Option<RunnerSignInSession> {
        if !open(session.state) {
            return None;
        }
        let key = format!("{}.cancel", self.key);
        let cancelled = self
            .with_api(|api| replayed(|| api.cancel_runner_sign_in_session(&session.id, &key)))
            .ok()?;
        checked(session, cancelled).ok().flatten()
    }

    fn completed(&self, session: &RunnerSignInSession) -> CommandResult {
        let Some(id) = &session.sign_in_id else {
            return Ok(self.events.failure(Some(&session.id), &invalid())?);
        };
        if self
            .renewing
            .as_ref()
            .is_some_and(|expected| expected.id != *id)
        {
            return Ok(self.events.failure(Some(&session.id), &invalid())?);
        }
        let result = self.with_api(|api| api.get_runner_sign_in(id))?;
        match result {
            Ok(sign_in)
                if sign_in.runner_id == session.runner_id
                    && sign_in.provider == session.provider
                    && self
                        .renewing
                        .as_ref()
                        .is_none_or(|before| sign_in.generation > before.generation) =>
            {
                Ok(self.events.result(
                    Some(&session.id),
                    "signed_in",
                    None,
                    Some(&sign_in),
                    &format!("✓ Signed in to {}.", agent_name(self.events.provider)),
                    ExitCode::Success,
                )?)
            }
            Ok(_) => Ok(self.events.failure(Some(&session.id), &invalid())?),
            Err(failure) => Ok(self.events.failure(Some(&session.id), &failure)?),
        }
    }
}

type Observation = Result<Option<RunnerSignInSession>, ExchangeFailure>;

enum ExchangeFailure {
    CodeMissing,
    AddressInvalid,
    Api(MemberGrantFailure),
}

impl From<MemberGrantFailure> for ExchangeFailure {
    fn from(failure: MemberGrantFailure) -> Self {
        Self::Api(failure)
    }
}

fn checked(
    started: &RunnerSignInSession,
    observed: Result<RunnerSignInSession, MemberGrantFailure>,
) -> Observation {
    let observed = observed?;
    if observed.id != started.id
        || observed.runner_id != started.runner_id
        || observed.provider != started.provider
        || observed.method != started.method
        || observed.sso != started.sso
        || (started.state == State::CodeSubmitted
            && matches!(observed.state, State::Starting | State::AwaitingCode))
        || (started.state == State::AwaitingApproval && observed.state == State::Starting)
    {
        return Err(invalid().into());
    }
    Ok(Some(observed))
}

const fn invalid() -> MemberGrantFailure {
    MemberGrantFailure::InvalidResponse {
        credential_rejected: false,
    }
}

fn open(state: State) -> bool {
    matches!(
        state,
        State::Starting | State::AwaitingCode | State::AwaitingApproval | State::CodeSubmitted
    )
}

fn provider_address(provider: RunnerSignInProvider, address: &str) -> bool {
    let domains: &[&str] = match provider {
        RunnerSignInProvider::ClaudeCode => &["claude.ai", "claude.com", "anthropic.com"],
        RunnerSignInProvider::Codex => &["openai.com", "chatgpt.com"],
    };
    url::Url::parse(address).is_ok_and(|url| {
        url.scheme() == "https"
            && url.domain().is_some_and(|host| {
                domains.iter().any(|&domain| {
                    host == domain
                        || host
                            .strip_suffix(domain)
                            .is_some_and(|label| label.ends_with('.'))
                })
            })
    })
}

fn codex_callback_address(code: &[u8]) -> bool {
    let Ok(address) = std::str::from_utf8(code) else {
        return false;
    };
    // Check the literal authority and path before URL normalization, as the runner does.
    let Some((authority, path)) = address
        .strip_prefix("http://")
        .and_then(|local| local.split_once('/'))
    else {
        return false;
    };
    let Some((host, port)) = authority.split_once(':') else {
        return false;
    };
    matches!(host, "localhost" | "127.0.0.1")
        && port.parse::<u16>().is_ok_and(|port| port != 0)
        && path.split(['?', '#']).next() == Some("auth/callback")
        && url::Url::parse(address).is_ok()
}

// The operation runtime receives signals while the worker waits for input. Both the worker and
// the second-signal exit can restore the terminal, even if the worker has not woken up yet.
#[derive(Default)]
struct Prompt(Mutex<Option<Termios>>);

impl Prompt {
    fn quiet(&self, control: &Control) -> anyhow::Result<()> {
        let mut saved = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if control.is_cancelled() {
            return Ok(());
        }
        let stdin = io::stdin();
        let original = tcgetattr(&stdin).context("read the terminal's settings")?;
        let mut quiet = original.clone();
        quiet
            .local_modes
            .remove(LocalModes::ECHO | LocalModes::ECHONL);
        quiet.local_modes.insert(LocalModes::ICANON);
        tcsetattr(&stdin, OptionalActions::Now, &quiet).context("turn off the terminal's echo")?;
        *saved = Some(original);
        Ok(())
    }

    fn restore(&self, discard: bool) {
        let mut saved = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(original) = saved.take() {
            let stdin = io::stdin();
            if discard {
                let _ = tcflush(&stdin, QueueSelector::IFlush);
            }
            let _ = tcsetattr(stdin, OptionalActions::Now, &original);
            let _ = io::stderr().write_all(b"\n");
        }
    }

    fn read(&self, control: &Control, paste: bool) -> anyhow::Result<Zeroizing<Vec<u8>>> {
        let stdin = io::stdin();
        let terminal = stdin.is_terminal();
        if terminal {
            self.quiet(control)?;
        }
        let read = (|| {
            if terminal && !control.is_cancelled() {
                let mut stderr = io::stderr().lock();
                let prompt = if paste {
                    "Paste the address your browser was sent to: "
                } else {
                    "Paste the authorization code: "
                };
                stderr.write_all(prompt.as_bytes())?;
                stderr.flush()?;
            }
            read_line(&stdin, terminal, control)
        })();
        self.restore(control.is_cancelled() || read.is_err());
        let label = if paste {
            "browser redirect address"
        } else {
            "authorization code"
        };
        one_line(label, MAX_CODE_BYTES, read?)
    }
}

fn read_line(
    stdin: &io::Stdin,
    terminal: bool,
    control: &Control,
) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    // Room for CRLF and a byte beyond the limit. At the limit, no further reads are needed.
    let mut line = Zeroizing::new(vec![0; MAX_CODE_BYTES + 3]);
    let mut filled = 0;
    let mut input = [PollFd::new(stdin, PollFlags::IN)];
    let timeout = Timespec {
        tv_sec: 0,
        tv_nsec: 100_000_000,
    };
    while filled < line.len() && !control.is_cancelled() {
        match poll(&mut input, Some(&timeout)) {
            Ok(0) | Err(rustix::io::Errno::INTR) => continue,
            Err(error) => {
                return Err(anyhow::Error::new(error).context("wait for the authorization code"));
            }
            Ok(_) => {}
        }
        let count = match rustix::io::read(stdin, &mut line[filled..]) {
            Err(rustix::io::Errno::INTR) => continue,
            result => result.context("read the authorization code")?,
        };
        if count == 0 {
            break;
        }
        if let Some(newline) = line[filled..filled + count]
            .iter()
            .position(|byte| *byte == b'\n')
        {
            filled += newline + 1;
            break;
        }
        filled += count;
        if terminal {
            // Canonical input returns one line, which may end with the terminal's EOF key.
            if filled == line.len() {
                tcflush(stdin, QueueSelector::IFlush).context("discard the rest of the code")?;
            }
            break;
        }
    }
    // The remainder of a read is already zeroed on drop. Clear any discarded bytes now, too.
    zeroize::Zeroize::zeroize(&mut line[filled..]);
    line.truncate(filled);
    Ok(line)
}

#[derive(Clone)]
struct Events {
    deployment: String,
    runner: String,
    provider: RunnerSignInProvider,
    json: bool,
}

impl Events {
    fn refuse_ended_sign_in(&self, sign_in: &RunnerSignIn) -> io::Result<ExitCode> {
        let connect = format!(
            "useful account credential connect {} --runner {}",
            self.provider, sign_in.runner_id
        );
        if self.json {
            let mut event = self.event(None, "sign_in_ended");
            event["signInId"] = json!(sign_in.id);
            event["connect"] = json!(connect);
            write_json_line(&event)?;
        } else {
            writeln!(
                io::stderr().lock(),
                "error: {} sign-in {} on {} has ended\n\nStart a new sign-in:\n  {connect}",
                agent_name(self.provider),
                sign_in.id,
                sign_in.runner_name,
            )?;
        }
        Ok(ExitCode::GeneralFailure)
    }

    fn awaiting_code(
        &self,
        session: &str,
        address: &str,
        opened: bool,
        paste: bool,
    ) -> io::Result<()> {
        if self.json {
            return write_json_line(&json!({
                "schemaVersion": 1,
                "event": "runner_sign_in",
                "outcome": "awaiting_code",
                "deployment": self.deployment,
                "sessionId": session,
                "runnerId": self.runner,
                "authorizationUrl": address,
                "opened": opened
            }));
        }
        let mut stdout = io::stdout().lock();
        if paste {
            writeln!(
                stdout,
                "Sign in to Codex by pasting the browser redirect address."
            )?;
        }
        writeln!(
            stdout,
            "Open this address to sign in to {}:",
            agent_name(self.provider)
        )?;
        writeln!(stdout, "  {address}")?;
        if paste {
            writeln!(
                stdout,
                "After you approve, your browser is sent to an address on localhost that will not load. Paste that address into this command."
            )?;
        }
        stdout.flush()
    }

    fn awaiting_approval(
        &self,
        session: &RunnerSignInSession,
        address: &str,
        code: &str,
        opened: bool,
    ) -> io::Result<()> {
        if self.json {
            let mut event = self.event(Some(&session.id), "awaiting_approval");
            event["method"] = json!(session.method);
            event["authorizationUrl"] = json!(address);
            event["userCode"] = json!(code);
            event["opened"] = json!(opened);
            return write_json_line(&event);
        }
        let mut stdout = io::stdout().lock();
        writeln!(
            stdout,
            "Sign in to {} with a device code.",
            agent_name(self.provider)
        )?;
        writeln!(stdout, "Open {address} and enter {code}.")?;
        writeln!(
            stdout,
            "Enable device code login in ChatGPT security settings or ask your workspace admin to enable it. You can also sign in with --paste."
        )?;
        stdout.flush()
    }

    fn address_invalid(&self, session: &str) -> io::Result<ExitCode> {
        if self.json {
            write_json_line(&self.event(Some(session), "address_invalid"))?;
        } else {
            writeln!(
                io::stderr().lock(),
                "error: invalid browser redirect address\n\nPaste the redirect address from this sign-in. It must use http://localhost or http://127.0.0.1 with a port and the /auth/callback path."
            )?;
        }
        Ok(ExitCode::GeneralFailure)
    }

    fn stopped(&self, session: Option<&str>, signal: ExitCode) -> anyhow::Result<ExitCode> {
        let outcome = if signal == ExitCode::Terminated {
            "terminated"
        } else {
            "interrupted"
        };
        let text = format!("{} sign-in {outcome}.", agent_name(self.provider));
        self.result(session, outcome, None, None, &text, signal)
    }

    fn ended(&self, session: &RunnerSignInSession) -> anyhow::Result<ExitCode> {
        let (outcome, ending) = match session.state {
            State::Failed => ("sign_in_failed", "failed"),
            State::Expired => ("sign_in_expired", "expired"),
            State::Cancelled => ("sign_in_cancelled", "was cancelled"),
            _ => return self.failure(Some(&session.id), &invalid()),
        };
        let reason = session.failure_reason.and_then(useful_support::wire_name);
        self.result(
            Some(&session.id),
            outcome,
            reason.as_deref(),
            None,
            &format!("{} sign-in {ending}.", agent_name(self.provider)),
            ExitCode::GeneralFailure,
        )
    }

    fn failure(
        &self,
        session: Option<&str>,
        failure: &MemberGrantFailure,
    ) -> anyhow::Result<ExitCode> {
        let report = match failure {
            MemberGrantFailure::LimitReached => ApiFailureReport::new(
                "limit_reached",
                "error: the runner has four open sign-in sessions",
                "Wait for a session on the runner to finish, then try again.",
                OutcomeClass::GeneralFailure,
            ),
            _ => output::report(&self.deployment, failure),
        };
        let code = report.class.exit_code();
        if self.json {
            let mut event = self.event(session, report.outcome);
            if let Some(category) = report.category {
                event["category"] = json!(category);
            }
            if let Some(retry_after) = report.retry_after {
                event["retryAfter"] = json!(retry_after);
            }
            write_json_line(&event)?;
        } else {
            writeln!(
                io::stderr().lock(),
                "{}\n\n{}",
                report.summary,
                report.remedy
            )?;
        }
        Ok(code)
    }

    fn event(&self, session: Option<&str>, outcome: &'static str) -> serde_json::Value {
        let mut event = json!({
            "schemaVersion": 1,
            "event": "runner_sign_in",
            "outcome": outcome,
            "deployment": self.deployment,
            "runnerId": self.runner
        });
        if let Some(session) = session {
            event["sessionId"] = json!(session);
        }
        event
    }

    fn result(
        &self,
        session: Option<&str>,
        outcome: &'static str,
        reason: Option<&str>,
        sign_in: Option<&RunnerSignIn>,
        text: &str,
        code: ExitCode,
    ) -> anyhow::Result<ExitCode> {
        if self.json {
            let mut event = self.event(session, outcome);
            if let Some(reason) = reason {
                event["reason"] = json!(reason);
            }
            if let Some(sign_in) = sign_in {
                event["signIn"] = json!(sign_in);
            }
            write_json_line(&event)?;
        } else {
            let mut stdout = io::stdout().lock();
            writeln!(stdout, "{text}")?;
            if let Some(reason) = reason {
                writeln!(stdout, "reason: {reason}")?;
            }
            if let Some(sign_in) = sign_in {
                writeln!(stdout, "sign-in: {}", sign_in.id)?;
                writeln!(
                    stdout,
                    "runner: {} ({})",
                    sign_in.runner_name, sign_in.runner_id
                )?;
                writeln!(stdout, "custody: facilitated")?;
                writeln!(stdout, "audience: owner_runs")?;
            }
            stdout.flush()?;
        }
        Ok(code)
    }
}
