//! Confirmation and statements of effect for credential commands.

use std::fmt;
use std::io::{self, BufRead, IsTerminal, Write};
use std::marker::PhantomData;

use clap::error::{ContextKind, ContextValue, ErrorKind};
use clap::{ArgAction, ArgMatches, Args, FromArgMatches};

use crate::exit_code::ExitCode;
use useful_api::MemberGrantKind;

/// The stop Cloud requests of the owner's runs when a native grant is revoked.
pub(in crate::cli) const NATIVE_REVOKE: &[&str] =
    &["each of your runs the credential's runner is serving will be asked to stop"];

/// What revoking an OAuth credential does.
pub(in crate::cli) const OAUTH_REVOKE: &[&str] = &[
    "Revoking this credential in Cloud also revokes it at the provider only where the provider supports revocation.",
];

/// What revoking a token does, whoever's it is.
pub(in crate::cli) const TOKEN_REVOKE: &[&str] = &[
    "the token credential is erased from Cloud; it stays valid at the service until it is ended there",
];

/// What revoking a secret does, whoever's it is.
pub(in crate::cli) const SECRET_REVOKE: &[&str] = &["the secret is erased from Cloud"];

/// What a statement depends on: the kind of the grant a leaf acts on, or that it acts on the
/// member's or the organization's token credential or secret.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::cli) enum Kind {
    Grant(MemberGrantKind),
    RunnerSignIn,
    Token,
    OrgToken,
    Secret,
    OrgSecret,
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
            Self::Secret => "your secret",
            Self::OrgSecret => "the organization's secret",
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

    /// Each kind's lines, for a refusal made before reading the credential.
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

pub(in crate::cli) trait Stated: Args {
    /// The leaf's command path, which the refusal's usage names.
    const COMMAND: &'static str;
    /// The statement.
    const STATEMENT: Statement;
    /// What the leaf does, as the refusal's remedy names it.
    const ACTION: &'static str;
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
fn go_on(asks: bool) -> anyhow::Result<Result<(), ExitCode>> {
    if !asks || ask(format_args!("Continue?"))? {
        return Ok(Ok(()));
    }
    writeln!(io::stderr().lock(), "error: not confirmed, nothing sent")?;
    Ok(Err(ExitCode::UsageError))
}

/// After stating what a command such as `useful org credential declare` does, when it
/// needs confirmation: on a terminal and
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
/// carry it.
pub(in crate::cli) struct Confirmation<C> {
    stated: PhantomData<fn() -> C>,
}

impl<C> fmt::Debug for Confirmation<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Confirmation").finish()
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
        if matches.get_flag(YES) {
            return Ok(Self {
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
