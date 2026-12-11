//! What a consent prints: the session the member has to approve and how it settled, as
//! text or as newline-delimited JSON events, and the grant it made. Nothing a response
//! adds beyond the model reaches output.

use std::io::{self, Write};

use anyhow::Context;
use serde::Serialize;

use super::super::super::super::ApiFailureReport;
use super::super::github_app_alternative;
use super::super::projection::grant_provider;
use crate::exit_code::{ExitCode, OutcomeClass};
use useful_api::{
    CredentialAudience, CredentialCustody, CredentialOwner, CredentialReason, Grant, GrantFailure,
    GrantSession, GrantSessionReason, GrantSessionStatus, GrantState,
};

/// A grant as the CLI presents it: the model's named fields only, enums as their wire
/// strings. Nothing a response adds beyond the model reaches output.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(in crate::cli) struct GrantView<'a> {
    id: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    identity_id: Option<&'a str>,
    provider: &'a str,
    scopes: &'a [String],
    state: GrantState,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<CredentialReason>,
    owner: CredentialOwner,
    custody: CredentialCustody,
    audience: CredentialAudience,
    #[serde(skip_serializing_if = "Option::is_none")]
    last_used_at: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    access_expires_at: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    refresh_expires_at: Option<&'a str>,
    created_at: &'a str,
}

impl<'a> GrantView<'a> {
    pub(in crate::cli) fn new(grant: &'a Grant) -> Self {
        Self {
            id: &grant.id,
            identity_id: grant.identity_id.as_deref(),
            provider: grant_provider(grant),
            scopes: &grant.scopes,
            state: grant.state,
            reason: grant.reason,
            owner: grant.owner,
            custody: grant.custody,
            audience: grant.audience,
            last_used_at: grant.last_used_at.as_deref(),
            access_expires_at: grant.access_expires_at.as_deref(),
            refresh_expires_at: grant.refresh_expires_at.as_deref(),
            created_at: &grant.created_at,
        }
    }

    pub(in crate::cli) fn write_human(&self, output: &mut impl Write) -> io::Result<()> {
        writeln!(output, "credential: {}", self.id)?;
        if let Some(identity_id) = self.identity_id {
            writeln!(output, "identity: {identity_id}")?;
        }
        writeln!(output, "provider: {}", self.provider)?;
        if self.scopes.is_empty() {
            writeln!(output, "scopes: none")?;
        } else {
            writeln!(output, "scopes: {}", self.scopes.join(", "))?;
        }
        writeln!(output, "state: {}", self.state)?;
        if let Some(reason) = self.reason {
            writeln!(output, "reason: {reason}")?;
        }
        writeln!(output, "owner: {}", self.owner)?;
        writeln!(output, "custody: {}", self.custody)?;
        writeln!(output, "audience: {}", self.audience)?;
        for (key, value) in [
            ("last used", self.last_used_at),
            ("access expires", self.access_expires_at),
            ("refresh expires", self.refresh_expires_at),
        ] {
            if let Some(value) = value {
                writeln!(output, "{key}: {value}")?;
            }
        }
        writeln!(output, "created: {}", self.created_at)
    }
}

/// A grant operation's failure as the member reads it.
pub(in crate::cli) fn report(deployment: &str, failure: &GrantFailure) -> ApiFailureReport {
    const SUBJECT: &str = "OAuth credential";
    match failure {
        GrantFailure::Unauthenticated => ApiFailureReport::unauthenticated(SUBJECT),
        GrantFailure::Forbidden => ApiFailureReport::forbidden(SUBJECT),
        GrantFailure::InvalidInput => ApiFailureReport::new(
            "invalid_input",
            "error: OAuth credential request rejected by the deployment",
            "Check the credential ID, --limit and --cursor values.",
            OutcomeClass::GeneralFailure,
        ),
        GrantFailure::NotFound => ApiFailureReport::new(
            "not_found",
            "error: OAuth credential not found",
            "List your credentials:\n  useful account credential list",
            OutcomeClass::GeneralFailure,
        ),
        GrantFailure::IdempotencyConflict => ApiFailureReport::idempotency_conflict(SUBJECT),
        GrantFailure::ConsentInProgress => ApiFailureReport::new(
            "consent_in_progress",
            "error: a consent for this provider is already in progress",
            "Finish that consent or wait for it to expire, then list your credentials:\n  useful account credential list",
            OutcomeClass::GeneralFailure,
        ),
        GrantFailure::ProviderUnavailable => ApiFailureReport::new(
            "provider_unavailable",
            "error: this deployment does not serve credentials for that provider",
            "Ask the deployment operator which providers it serves credentials for.",
            OutcomeClass::Unreachable,
        ),
        GrantFailure::RateLimited { retry_after } => {
            ApiFailureReport::rate_limited(SUBJECT, *retry_after)
        }
        GrantFailure::Unreachable { category } => {
            ApiFailureReport::unreachable(deployment, *category)
        }
        GrantFailure::InvalidResponse { .. } => ApiFailureReport::invalid_response(SUBJECT),
    }
}

/// The provider a consent asks: as its wire name, which a start request names, and as its name in
/// prose; and the grant `useful account credential reconnect` named, when that command started the
/// consent, which the remedy of a consent that did not complete names.
#[derive(Clone, Copy)]
pub(in crate::cli) struct ConsentProvider<'a> {
    pub(in crate::cli) name: &'a str,
    pub(in crate::cli) title: &'a str,
    pub(in crate::cli) organization_id: Option<&'a str>,
    pub(in crate::cli) reconnects: Option<&'a str>,
}

impl<'a> ConsentProvider<'a> {
    /// The provider of a session `GrantApi` answered: one of the three this client has a title
    /// for, or any other OAuth provider, named and titled by its id.
    fn of_session(provider: &'a str) -> Self {
        [
            ConsentProvider::GITHUB,
            ConsentProvider::GITLAB_COM,
            ConsentProvider::LINEAR,
        ]
        .into_iter()
        .find(|known| known.name == provider)
        .unwrap_or(Self {
            name: provider,
            title: provider,
            organization_id: None,
            reconnects: None,
        })
    }

    /// The command that runs the consent again: `reconnect` of the grant it named, or else
    /// `create` of the provider, which `create` makes when the member holds none.
    fn command(self) -> String {
        match self.reconnects {
            Some(grant) => format!("useful account credential reconnect {grant}"),
            None => {
                let mut command = format!("useful account credential connect {}", self.name);
                if let Some(id) = self.organization_id {
                    command.push_str(&format!(" --org {id}"));
                }
                command
            }
        }
    }

    fn remedy(self) -> String {
        format!("Run {} again.", self.command())
    }
}

impl ConsentProvider<'static> {
    pub(in crate::cli) const GITHUB: Self = Self {
        name: "github",
        title: "GitHub",
        organization_id: None,
        reconnects: None,
    };
    pub(in crate::cli) const GITLAB_COM: Self = Self {
        name: "gitlab.com",
        title: "GitLab.com",
        organization_id: None,
        reconnects: None,
    };
    pub(in crate::cli) const LINEAR: Self = Self {
        name: "linear",
        title: "Linear",
        organization_id: None,
        reconnects: None,
    };
}

/// One line of a consent's JSON output: the consent it started, or its result.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ConsentEvent<'a> {
    schema_version: u8,
    event: &'static str,
    deployment: &'a str,
    outcome: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    session_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    provider: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    organization_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    authorization_url: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    expires_at: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(rename = "credential")]
    grant: Option<&'a GrantView<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(rename = "credentialId")]
    grant_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    category: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    retry_after: Option<u64>,
    /// The other choice than the member's own sign-in, for a `github` consent that did not
    /// complete or was refused for want of GitHub.
    #[serde(skip_serializing_if = "Option::is_none")]
    alternative: Option<&'a str>,
}

impl<'a> ConsentEvent<'a> {
    const fn result(deployment: &'a str, outcome: &'static str) -> Self {
        Self {
            schema_version: 1,
            event: "consent_result",
            deployment,
            outcome,
            session_id: None,
            provider: None,
            organization_id: None,
            authorization_url: None,
            expires_at: None,
            reason: None,
            grant: None,
            grant_id: None,
            category: None,
            retry_after: None,
            alternative: None,
        }
    }
}

/// A consent session as the CLI presents it: its named fields only, so nothing a response
/// adds beyond the model reaches output.
pub(super) struct SessionView<'a> {
    id: &'a str,
    provider: ConsentProvider<'a>,
    organization: Option<&'a str>,
    status: GrantSessionStatus,
    authorization_url: Option<&'a str>,
    expires_at: &'a str,
    reason: Option<GrantSessionReason>,
    grant: Option<GrantView<'a>>,
}

impl<'a> SessionView<'a> {
    /// The session `consent` started or polled. It keeps the consent's provider, and its title,
    /// when the session names it, as a consent begun by provider always does.
    pub(super) fn new(
        session: &'a GrantSession,
        consent: ConsentProvider<'a>,
        organization: Option<&'a str>,
    ) -> Self {
        Self {
            id: &session.id,
            provider: if session.provider == consent.name {
                consent
            } else {
                ConsentProvider::of_session(&session.provider)
            },
            organization,
            status: session.status,
            authorization_url: session.authorization_url.as_deref(),
            expires_at: &session.expires_at,
            reason: session.reason_code,
            grant: session.result_credential.as_deref().map(GrantView::new),
        }
    }

    /// The ID of the grant the consent made, once it settled with one.
    pub(super) fn grant_id(&self) -> Option<&'a str> {
        self.grant.as_ref().map(|grant| grant.id)
    }

    pub(super) fn is_pending(&self) -> bool {
        self.status == GrantSessionStatus::ProviderCredentialSessionStatusPending
    }

    /// Where the member approves a pending consent.
    pub(super) const fn authorization_url(&self) -> Option<&'a str> {
        self.authorization_url
    }

    /// Prints the consent the member has to approve and where to approve it.
    pub(super) fn write_pending(&self, deployment: &str, json: bool) -> anyhow::Result<ExitCode> {
        if json {
            write_json_line(&ConsentEvent {
                event: "consent_required",
                session_id: Some(self.id),
                provider: Some(self.provider.name),
                organization_id: self.provider.organization_id,
                authorization_url: self.authorization_url,
                expires_at: Some(self.expires_at),
                ..ConsentEvent::result(deployment, "pending")
            })?;
            return Ok(ExitCode::Success);
        }
        let mut stdout = io::stdout().lock();
        writeln!(stdout, "! OAuth credential consent awaits your approval.")?;
        self.write_fields(&mut stdout, deployment)?;
        if let Some(url) = self.authorization_url {
            writeln!(
                stdout,
                "\nOpen this URL to approve access as your {} user:\n  {url}\nThen choose Confirm on the Useful Machinery page that opens.",
                self.provider.title
            )?;
        }
        stdout.flush()?;
        Ok(ExitCode::Success)
    }

    /// Prints how the consent settled; only a completed consent succeeds.
    pub(super) fn write_result(
        &self,
        deployment: &str,
        follows_pending: bool,
        json: bool,
    ) -> anyhow::Result<ExitCode> {
        let (outcome, verdict) = match self.status {
            GrantSessionStatus::ProviderCredentialSessionStatusPending => {
                return self.write_pending(deployment, json);
            }
            GrantSessionStatus::ProviderCredentialSessionStatusCompleted => ("completed", None),
            GrantSessionStatus::ProviderCredentialSessionStatusFailed => ("failed", Some("failed")),
            GrantSessionStatus::ProviderCredentialSessionStatusExpired => {
                ("expired", Some("expired"))
            }
            GrantSessionStatus::ProviderCredentialSessionStatusNeedsAttention => {
                ("needs_attention", Some("needs attention"))
            }
        };
        let code = if verdict.is_some() {
            ExitCode::GeneralFailure
        } else {
            ExitCode::Success
        };
        if json {
            write_json_line(&ConsentEvent {
                session_id: Some(self.id),
                organization_id: self.provider.organization_id,
                reason: self.reason.map(reason_code),
                alternative: verdict.and(github_app_alternative(self.provider.name)),
                grant: self.grant.as_ref(),
                ..ConsentEvent::result(deployment, outcome)
            })?;
            return Ok(code);
        }
        let mut stdout = io::stdout().lock();
        if follows_pending {
            writeln!(stdout)?;
        }
        match (verdict, &self.grant) {
            (None, Some(grant)) => {
                writeln!(stdout, "✓ OAuth credential created.")?;
                grant.write_human(&mut stdout)?;
                writeln!(stdout, "deployment: {deployment}")?;
            }
            (None, None) => {
                writeln!(stdout, "✓ OAuth credential consent completed.")?;
                self.write_fields(&mut stdout, deployment)?;
            }
            (Some(verdict), _) => {
                match self.reason {
                    Some(reason) => writeln!(
                        stdout,
                        "✗ OAuth credential consent {verdict}: {}.",
                        self.reason_words(reason)
                    )?,
                    None => writeln!(stdout, "✗ OAuth credential consent {verdict}.")?,
                }
                self.write_fields(&mut stdout, deployment)?;
                writeln!(stdout, "\n{}", self.remedy())?;
                write_alternative(&mut stdout, github_app_alternative(self.provider.name))?;
            }
        }
        stdout.flush()?;
        Ok(code)
    }

    fn write_fields(&self, output: &mut impl Write, deployment: &str) -> io::Result<()> {
        writeln!(output, "session: {}", self.id)?;
        writeln!(output, "provider: {}", self.provider.name)?;
        if let Some(organization) = self.provider.organization_id {
            writeln!(output, "organization: {organization}")?;
        }
        if self.is_pending() {
            writeln!(output, "expires: {}", self.expires_at)?;
        }
        if let Some(reason) = self.reason {
            writeln!(output, "reason: {}", reason_code(reason))?;
        }
        writeln!(output, "deployment: {deployment}")
    }

    /// The next step after a consent that did not complete. A GitHub subject mismatch can only
    /// come from a reconnect tied to a specific credential. The CLI starts consent by provider.
    fn remedy(&self) -> String {
        if self.provider.name == ConsentProvider::GITHUB.name
            && self.reason
                == Some(GrantSessionReason::ProviderCredentialSessionReasonCodeSubjectMismatch)
        {
            return "This CLI starts GitHub consent by provider.".to_owned();
        }
        if let Some(organization) = self.organization {
            return organization_remedy(self.provider, organization);
        }
        let title = self.provider.title;
        match self.reason {
            Some(GrantSessionReason::ProviderCredentialSessionReasonCodeSubjectMismatch) => {
                format!(
                    "Consenting again as that {title} user cannot succeed. Sign in to {title} as a user no other account has linked, then run:\n  {}",
                    self.provider.command()
                )
            }
            _ => self.provider.remedy(),
        }
    }

    fn reason_words(&self, reason: GrantSessionReason) -> String {
        let provider = self.provider.title;
        match reason {
            GrantSessionReason::ProviderCredentialSessionReasonCodeConsentDenied => {
                "the connection was denied".to_owned()
            }
            GrantSessionReason::ProviderCredentialSessionReasonCodeSessionExpired => {
                "the consent expired before the connection was confirmed".to_owned()
            }
            GrantSessionReason::ProviderCredentialSessionReasonCodeOwnerAuthorityLost => {
                "your account can no longer complete it".to_owned()
            }
            GrantSessionReason::ProviderCredentialSessionReasonCodeSubjectMismatch
                if self.provider.name == ConsentProvider::GITHUB.name =>
            {
                "GitHub returned a different account from the one on the credential being reconnected"
                    .to_owned()
            }
            GrantSessionReason::ProviderCredentialSessionReasonCodeSubjectMismatch => {
                format!(
                    "the {provider} user you approved as is linked to another Useful Machinery account"
                )
            }
            GrantSessionReason::ProviderCredentialSessionReasonCodeExchangeFailed => {
                format!("{provider} did not issue the credential")
            }
            GrantSessionReason::ProviderCredentialSessionReasonCodeExchangeAmbiguous => {
                format!("the answer from {provider} could not be confirmed")
            }
            GrantSessionReason::ProviderCredentialSessionReasonCodeLinkLimitReached => {
                "your account has reached its limit of linked identities".to_owned()
            }
        }
    }
}

const fn reason_code(reason: GrantSessionReason) -> &'static str {
    match reason {
        GrantSessionReason::ProviderCredentialSessionReasonCodeConsentDenied => "consent_denied",
        GrantSessionReason::ProviderCredentialSessionReasonCodeSessionExpired => "session_expired",
        GrantSessionReason::ProviderCredentialSessionReasonCodeOwnerAuthorityLost => {
            "owner_authority_lost"
        }
        GrantSessionReason::ProviderCredentialSessionReasonCodeSubjectMismatch => {
            "subject_mismatch"
        }
        GrantSessionReason::ProviderCredentialSessionReasonCodeExchangeFailed => "exchange_failed",
        GrantSessionReason::ProviderCredentialSessionReasonCodeExchangeAmbiguous => {
            "exchange_ambiguous"
        }
        GrantSessionReason::ProviderCredentialSessionReasonCodeLinkLimitReached => {
            "link_limit_reached"
        }
    }
}

/// Reports a consent's start or poll that failed, naming the session once it is known.
pub(super) fn write_consent_failure(
    deployment: &str,
    provider: ConsentProvider<'_>,
    organization: Option<&str>,
    session_id: Option<&str>,
    failure: &GrantFailure,
    json: bool,
) -> anyhow::Result<ExitCode> {
    let mut report = report(deployment, failure);
    let mut alternative = None;
    match (failure, session_id) {
        (GrantFailure::Forbidden, None) if organization.is_some() => {
            report.summary =
                "! Only an owner can connect the organization's OAuth credential.".to_owned();
            report.remedy = "Ask an owner of the organization to connect it.".to_owned();
        }
        (GrantFailure::NotFound, None) if organization.is_some() => {
            report.summary = "error: organization not found".to_owned();
            report.remedy = "Check the organization named by --org.".to_owned();
        }
        (GrantFailure::ConsentInProgress, _) if organization.is_some() => {
            report.remedy =
                "Finish the pending consent or wait for it to expire before trying again."
                    .to_owned();
        }
        (GrantFailure::NotFound, None) => {
            report.summary = "error: linked identity not found".to_owned();
            "List your linked identities:\n  useful account identity list"
                .clone_into(&mut report.remedy);
        }
        (GrantFailure::NotFound, Some(_)) => {
            report.summary = "error: OAuth credential consent not found".to_owned();
            report.remedy = organization.map_or_else(
                || provider.remedy(),
                |organization| organization_remedy(provider, organization),
            );
        }
        (GrantFailure::InvalidInput, _) => "Check the provider.".clone_into(&mut report.remedy),
        (GrantFailure::ProviderUnavailable, _) => {
            report.summary = format!(
                "error: this deployment does not serve credentials for {} yet",
                provider.title
            );
            alternative = github_app_alternative(provider.name);
        }
        _ => {}
    }
    write_refusal_naming(deployment, session_id, &report, alternative, json)
}

fn organization_remedy(provider: ConsentProvider<'_>, organization: &str) -> String {
    let leaf = if provider.reconnects.is_some() {
        "reconnect"
    } else {
        "connect"
    };
    format!(
        "Run useful org credential {leaf} {} --org {organization} again.",
        provider.name
    )
}

/// Reports a refusal as a consent's result: on standard output as its JSON event, or on
/// standard error with its remedy.
pub(in crate::cli) fn write_refusal(
    deployment: &str,
    session_id: Option<&str>,
    report: &ApiFailureReport,
    json: bool,
) -> anyhow::Result<ExitCode> {
    write_refusal_naming(deployment, session_id, report, None, json)
}

/// [`write_refusal`], naming `alternative` as the other choice after the
/// remedy.
fn write_refusal_naming(
    deployment: &str,
    session_id: Option<&str>,
    report: &ApiFailureReport,
    alternative: Option<&str>,
    json: bool,
) -> anyhow::Result<ExitCode> {
    if json {
        write_json_line(&ConsentEvent {
            session_id,
            category: report.category,
            retry_after: report.retry_after,
            alternative,
            ..ConsentEvent::result(deployment, report.outcome)
        })?;
    } else {
        let mut stderr = io::stderr().lock();
        writeln!(stderr, "{}", report.summary)?;
        if let Some(id) = session_id {
            writeln!(stderr, "session: {id}")?;
        }
        writeln!(stderr, "\n{}", report.remedy)?;
        write_alternative(&mut stderr, alternative)?;
    }
    Ok(report.class.exit_code())
}

/// Shows the organization owner's command to enable the GitHub App for member runs.
fn write_alternative(output: &mut impl Write, alternative: Option<&str>) -> io::Result<()> {
    match alternative {
        Some(command) => writeln!(
            output,
            "\nAn organization owner can enable the GitHub App for member runs.\n  {command}"
        ),
        None => Ok(()),
    }
}

/// Reports, after the consent's own result, that the consent `useful account credential reconnect`
/// ran was given as another account than the one the grant `named` is linked to: the consent made
/// or renewed the grant `made`, and `named` is as it was. Under `--json` it is one more event, with
/// outcome `not_reconnected` and the named grant's ID; the consent's result before it carries the
/// grant made. Exits 1.
pub(in crate::cli) fn write_not_reconnected(
    deployment: &str,
    provider: ConsentProvider<'_>,
    named: &str,
    made: &str,
    json: bool,
) -> anyhow::Result<ExitCode> {
    if json {
        write_json_line(&ConsentEvent {
            event: "reconnect_result",
            provider: Some(provider.name),
            grant_id: Some(named),
            ..ConsentEvent::result(deployment, "not_reconnected")
        })?;
    } else {
        let mut stderr = io::stderr().lock();
        writeln!(
            stderr,
            "error: credential {named} was not reconnected: the consent was given as another {} account\n\
             credential made: {made}\n\n\
             Consent as the account credential {named} is linked to:\n  \
             useful account credential reconnect {named}",
            provider.title
        )?;
    }
    Ok(ExitCode::GeneralFailure)
}

/// Reports a wait that stopped before the consent settled; the consent itself continues.
pub(super) fn write_consent_stopped(
    deployment: &str,
    organization: Option<&str>,
    session_id: Option<&str>,
    outcome: &'static str,
    json: bool,
) -> anyhow::Result<()> {
    if json {
        return write_json_line(&ConsentEvent {
            session_id,
            ..ConsentEvent::result(deployment, outcome)
        });
    }
    let mut stderr = io::stderr().lock();
    writeln!(
        stderr,
        "error: OAuth credential consent {}",
        outcome.replace('_', " ")
    )?;
    if let Some(id) = session_id {
        writeln!(stderr, "session: {id}")?;
    }
    if let Some(organization) = organization {
        writeln!(
            stderr,
            "\nList the organization's credentials before starting another consent:\n  useful org credential list --org {organization}"
        )?;
    } else {
        writeln!(
            stderr,
            "\nList your credentials before starting another consent:\n  useful account credential list"
        )?;
    }
    Ok(())
}

fn write_json_line(value: &impl Serialize) -> anyhow::Result<()> {
    super::super::super::super::write_json_line(value).context("write JSON OAuth credential event")
}
