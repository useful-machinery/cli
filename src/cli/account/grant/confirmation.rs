//! The statement a leaf of `useful account credential` makes before it acts on a grant or a
//! token, and its `--yes`,
//! which refuses a missing confirmation with that statement, or, for `authorize` and
//! `deauthorize` on a terminal, is asked for in its place. The `[y/N]` question every grant
//! command asks on a terminal is here too.

use std::fmt;
use std::io::{self, BufRead, IsTerminal, Write};
use std::marker::PhantomData;

use clap::error::{ContextKind, ContextValue, ErrorKind};
use clap::{ArgAction, ArgMatches, Args, CommandFactory, FromArgMatches};

use crate::exit_code::ExitCode;
use useful_api::{CredentialAudience, MemberGrantKind};

/// Who can use a native grant once a runner holds it.
pub(in crate::cli) const NATIVE_AUTHORIZE: &[&str] = &[
    "every run the runner serves can use the credential, whichever member caused the run",
    "every step on the runner can read the credential",
];

/// The stop Cloud requests of the runner's run when a native grant's authorization
/// ends.
pub(in crate::cli) const NATIVE_DEAUTHORIZE: &[&str] =
    &["the run the runner is serving will be asked to stop, whichever member started it"];

/// The stop Cloud requests of each runner's run when a native grant is revoked.
pub(in crate::cli) const NATIVE_REVOKE: &[&str] = &[
    "the run each of the credential's runners is serving will be asked to stop, whichever \
     member started it",
];

/// What ending a runner's authorization for a token does, whoever's it is.
pub(in crate::cli) const TOKEN_DEAUTHORIZE: &[&str] = &[
    "the runner is issued the token no more; a running assignment loses it at its next refresh, \
     within five minutes",
];

/// What revoking an OAuth credential does.
pub(in crate::cli) const OAUTH_REVOKE: &[&str] = &[
    "Revoking this credential in Cloud also revokes it at the provider only where the provider supports revocation.",
];

/// What revoking a token does, whoever's it is.
pub(in crate::cli) const TOKEN_REVOKE: &[&str] = &[
    "the token credential is erased from Cloud; it stays valid at the service until it is ended there",
];

/// The effect of ending a runner's authorization for a secret.
pub(in crate::cli) const SECRET_DEAUTHORIZE: &[&str] = &[
    "the runner cannot be issued the secret again under this authorization",
    "ending this authorization asks no run to stop",
];

/// What revoking a secret does, whoever's it is.
pub(in crate::cli) const SECRET_REVOKE: &[&str] =
    &["the secret is erased from Cloud and its runner authorizations end"];

/// What a statement depends on: the kind of the grant a leaf acts on, or that it acts on the
/// member's or the organization's token of a token service or secret, or on a runner's authorization
/// for one of the organization's connections.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::cli) enum Kind {
    Grant(MemberGrantKind),
    RunnerSignIn,
    Token,
    OrgToken,
    OrgOAuth(CredentialAudience),
    Secret,
    OrgSecret,
    Connection,
}

impl Kind {
    /// What the statement of several kinds calls a subject of this kind.
    const fn subject(self) -> &'static str {
        match self {
            Self::Grant(MemberGrantKind::ProviderCredentialKindOAuth) => "an OAuth credential",
            Self::Grant(MemberGrantKind::ProviderCredentialKindNative) => "a native credential",
            Self::RunnerSignIn => "a runner sign-in",
            Self::Token => "your token credential",
            Self::OrgToken => "the organization's token credential",
            Self::OrgOAuth(_) => "the organization's OAuth credential",
            Self::Secret => "your secret",
            Self::OrgSecret => "the organization's secret",
            Self::Connection => "an integration",
        }
    }
}

/// What acting does, by the kind of what the leaf acts on, which it knows only once it has read
/// what the name names: the lines of each kind the leaf can act on, in the order a statement of
/// them all states them.
pub(in crate::cli) struct Statement(pub(in crate::cli) &'static [(Kind, &'static [&'static str])]);

impl Statement {
    /// The lines that state what acting on a subject of `kind` does.
    pub(in crate::cli) fn of(&self, kind: Kind) -> &'static [&'static str] {
        self.0
            .iter()
            .find_map(|(of, lines)| (*of == kind).then_some(*lines))
            .unwrap_or_default()
    }

    /// Every line, each attributed to its kind: a refusal made before anything is read, and
    /// `authorize --all`, which acts on every kind, state them all.
    pub(in crate::cli) fn every_line(&self) -> Vec<String> {
        self.0
            .iter()
            .flat_map(|(kind, lines)| {
                lines
                    .iter()
                    .map(move |line| format!("for {}, {line}", kind.subject()))
            })
            .collect()
    }
}

/// The change to a credential's runner or pool authorization.
#[derive(Clone, Copy)]
pub(super) enum AuthorizationAction {
    Authorize,
    Deauthorize,
}

impl AuthorizationAction {
    pub(super) const fn action(self, personal: bool) -> &'static str {
        match (self, personal) {
            (Self::Authorize, true) => "to authorize the personal pool",
            (Self::Authorize, false) => "to authorize the runner pool",
            (Self::Deauthorize, true) => "to end the personal pool's authorization",
            (Self::Deauthorize, false) => "to end the runner pool's authorization",
        }
    }

    pub(super) fn lines<C: Stated>(self, kind: Option<Kind>, personal: bool) -> Vec<String> {
        let common = match (self, personal) {
            (Self::Authorize, true) if kind != Some(Kind::Token) => Some(
                "every runner your personal pool holds now or later can use the credential without further approval",
            ),
            (Self::Authorize, false) if kind != Some(Kind::Token) => Some(
                "every runner the pool holds now or later can use the credential without further approval",
            ),
            (Self::Authorize, _) => None,
            (Self::Deauthorize, _) => Some("a runner's own authorization stays in force"),
        };
        let mut lines: Vec<_> = common.into_iter().map(str::to_owned).collect();
        for subject in [
            Kind::Grant(MemberGrantKind::ProviderCredentialKindOAuth),
            Kind::Grant(MemberGrantKind::ProviderCredentialKindNative),
            Kind::Token,
        ] {
            if kind.is_some_and(|kind| kind != subject) {
                continue;
            }
            let statements = match (self, subject) {
                (Self::Authorize, Kind::Token) => &[
                    "every run on any runner the pool holds now or later whose actor is you can be issued the token when its workflow declares, with side member or any, the service or, for a coding agent's API key, the coding agent",
                    "the steps of such a run can read the token",
                ][..],
                (Self::Deauthorize, Kind::Token) => &[
                    "the token is no longer issued through the pool; a running assignment relying on this authorization loses the token at its next refresh, within five minutes",
                ][..],
                (Self::Deauthorize, Kind::Grant(MemberGrantKind::ProviderCredentialKindOAuth)) => {
                    &[
                        "no runner is issued a token through the pool again; a token already issued expires on its own lifetime",
                    ][..]
                }
                (Self::Deauthorize, Kind::Grant(MemberGrantKind::ProviderCredentialKindNative)) => {
                    &[
                        "each runner holding the login only through the pool is asked to stop the run it serves, whichever member started it",
                    ][..]
                }
                _ => C::STATEMENT.of(subject),
            };
            lines.extend(statements.iter().map(|line| match kind {
                Some(_) => (*line).to_owned(),
                None => format!("for {}, {line}", subject.subject()),
            }));
        }
        lines
    }
}

/// A leaf that states what acting does before it acts, and in place of acting when `--yes` is
/// missing where it cannot ask: `authorize` who can use the grant, `revoke` and `deauthorize`
/// the runs that will be asked to stop.
pub(in crate::cli) trait Stated: Args {
    /// The leaf's command path, which the refusal's usage names.
    const COMMAND: &'static str;
    /// The statement.
    const STATEMENT: Statement;
    /// What the leaf does, as the refusal's remedy names it.
    const ACTION: &'static str;

    /// Whether a missing `--yes` is left to the leaf rather than refused before it runs, so that
    /// it can ask in its place ([`asks`]): only `authorize` and `deauthorize` do.
    const ASKS: bool = false;
}

/// States `lines`, on standard error under `heading`: what a leaf is about to do.
pub(in crate::cli) fn state(
    heading: fmt::Arguments<'_>,
    lines: &[impl AsRef<str>],
) -> io::Result<()> {
    let mut stderr = io::stderr().lock();
    writeln!(stderr, "{heading}")?;
    for line in lines {
        writeln!(stderr, "  {}", line.as_ref())?;
    }
    Ok(())
}

/// Whether a grant command can ask the member: standard input and standard error both are
/// terminals. Standard output may be piped, since it carries only the result.
pub(in crate::cli) fn can_ask() -> bool {
    io::stdin().is_terminal() && io::stderr().is_terminal()
}

/// Asks `question` on standard error with `[y/N]` and reads one line of answer from standard
/// input: whether it is yes. The grant commands ask every question this way.
pub(in crate::cli) fn ask(question: fmt::Arguments<'_>) -> io::Result<bool> {
    let mut stderr = io::stderr().lock();
    write!(stderr, "{question} [y/N] ")?;
    stderr.flush()?;
    let mut answer = String::new();
    io::stdin().lock().read_line(&mut answer)?;
    Ok(matches!(
        answer.trim().to_ascii_lowercase().as_str(),
        "y" | "yes"
    ))
}

/// After the statement of a leaf given its runner without `--yes` where it can ask: asks
/// whether to go on, the question `--yes` stands for. Any answer but yes is reported,
/// having sent nothing, and the leaf exits 2.
pub(in crate::cli) fn go_on(asks: bool) -> anyhow::Result<Result<(), ExitCode>> {
    if !asks || ask(format_args!("Continue?"))? {
        return Ok(Ok(()));
    }
    writeln!(io::stderr().lock(), "error: not confirmed, nothing sent")?;
    Ok(Err(ExitCode::UsageError))
}

/// After the statement of a leaf that reads what it acts on before it states it, as `useful
/// org credential authorize` of a connection does, whose runner `asks`: on a terminal and
/// without `json`, asks as [`go_on`] does; elsewhere refuses with exit 2, having sent
/// nothing, naming `action`, what the leaf does, and `command_line`, the leaf's command line
/// with `--yes`.
pub(in crate::cli) fn go_on_or_refuse(
    asks: bool,
    json: bool,
    action: &str,
    command_line: &str,
) -> anyhow::Result<Result<(), ExitCode>> {
    if !asks || (!json && can_ask()) {
        return go_on(asks);
    }
    writeln!(
        io::stderr().lock(),
        "error: the required argument '--{YES}' was not provided, nothing sent\n\n{action}, run \
         the command again with --{YES}:\n  {command_line}"
    )?;
    Ok(Err(ExitCode::UsageError))
}

/// The `--yes` of a `Stated` leaf `C`, required like `ConfirmationArgs`, whose absence is
/// refused with the leaf's statement: clap's own refusal of a missing required argument cannot
/// carry it. A leaf that asks in its place (`Stated::ASKS`) parses without it and checks it as
/// it runs ([`asks`]).
pub(in crate::cli) struct Confirmation<C> {
    /// Whether `--yes` was given: always, unless the leaf asks in its place.
    pub(in crate::cli) yes: bool,
    stated: PhantomData<fn() -> C>,
}

impl<C> fmt::Debug for Confirmation<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Confirmation")
            .field("yes", &self.yes)
            .finish()
    }
}

const YES: &str = "yes";

impl<C: Stated> Args for Confirmation<C> {
    fn augment_args(command: clap::Command) -> clap::Command {
        command.arg(
            clap::Arg::new(YES)
                .long(YES)
                .action(ArgAction::SetTrue)
                .help("Confirm this action"),
        )
    }

    fn augment_args_for_update(command: clap::Command) -> clap::Command {
        Self::augment_args(command)
    }
}

impl<C: Stated> FromArgMatches for Confirmation<C> {
    fn from_arg_matches(matches: &ArgMatches) -> Result<Self, clap::Error> {
        let yes = matches.get_flag(YES);
        if yes || C::ASKS {
            return Ok(Self {
                yes,
                stated: PhantomData,
            });
        }
        Err(missing_yes::<C>(C::STATEMENT.every_line(), C::ACTION))
    }

    fn update_from_arg_matches(&mut self, matches: &ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

/// Whether the leaf `C`, given its runner, asks before it acts: not with `--yes`; without it,
/// where it can ask, `--json` absent, it asks after its statement ([`go_on`]). Elsewhere it
/// refuses, before anything is read or sent, as a missing `--yes` is refused when the command
/// line is parsed, and exits 2.
pub(in crate::cli) fn asks<C: Stated>(
    yes: bool,
    json: bool,
) -> anyhow::Result<Result<bool, ExitCode>> {
    asks_with::<C>(yes, json, || C::STATEMENT.every_line(), C::ACTION)
}

pub(super) fn asks_with<C: Stated>(
    yes: bool,
    json: bool,
    lines: impl FnOnce() -> Vec<String>,
    action: &str,
) -> anyhow::Result<Result<bool, ExitCode>> {
    if yes {
        return Ok(Ok(false));
    }
    if !json && can_ask() {
        return Ok(Ok(true));
    }
    missing_yes::<C>(lines(), action)
        .format(&mut super::super::super::Cli::command())
        .print()?;
    Ok(Err(ExitCode::UsageError))
}

/// The refusal of a missing `--yes` for the leaf `C`: what acting does for both kinds, since
/// it is made before the grant is read, and the remedy that names `--yes`.
fn missing_yes<C: Stated>(lines: Vec<String>, action: &str) -> clap::Error {
    let mut error = usage_error::<C>(ErrorKind::MissingRequiredArgument);
    error.insert(
        ContextKind::InvalidArg,
        ContextValue::Strings(vec![format!("--{YES}")]),
    );
    let remedy = format!("{action}, run the command again with --{YES}");
    error.insert(
        ContextKind::Suggested,
        ContextValue::StyledStrs(lines.into_iter().chain([remedy]).map(Into::into).collect()),
    );
    error
}

/// A usage error of kind `kind` with the usage of the leaf `C` at `C::COMMAND`, which the error's
/// context completes: an error a leaf raises as it reads its arguments is formatted with the
/// root command, whose usage is not the leaf's.
fn usage_error<C: Stated>(kind: ErrorKind) -> clap::Error {
    let mut error = clap::Error::new(kind);
    let name = C::COMMAND.rsplit(' ').next().unwrap_or(C::COMMAND);
    let mut command = C::augment_args(clap::Command::new(name)).bin_name(C::COMMAND);
    error.insert(
        ContextKind::Usage,
        ContextValue::StyledStr(command.render_usage()),
    );
    error
}
