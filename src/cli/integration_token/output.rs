//! How a token service's token is printed: the record's view, which every command that shows a
//! token prints, the report of a token connected, replaced, shown or revoked, and a refusal with
//! its remedy. Only the record's named fields are printed, so nothing an answer adds beyond the
//! model, a token least of all, reaches output.

use std::collections::BTreeMap;
use std::io::{self, Write};

use anyhow::Context;
use serde::{Serialize, Serializer};

use super::super::ApiFailureReport;
use crate::exit_code::ExitCode;
use useful_api::{
    CredentialAudience, CredentialCustody, CredentialOwner, CredentialReason, CredentialState,
    IntegrationToken, IntegrationTokenAuthorization,
};
use useful_execution::visible_text;
use useful_support::NextAction;

/// The organization whose token it is: its ID, which a token always states, and its slug where
/// the command was given one.
#[derive(Serialize)]
struct OrganizationView<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    slug: Option<&'a str>,
}

impl<'a> OrganizationView<'a> {
    /// The view of the organization `id` names, with `slug` where it says more than the ID.
    fn new(id: Option<&'a str>, slug: Option<&'a str>) -> Self {
        Self {
            id,
            slug: slug.filter(|slug| Some(*slug) != id),
        }
    }
}

/// Writes the line that states a token's owner and, for an organization's, the organization,
/// whose slug is another party's text and is printed visibly.
fn write_owner(
    output: &mut impl Write,
    owner: CredentialOwner,
    organization: Option<&OrganizationView<'_>>,
) -> io::Result<()> {
    match organization.map(|organization| (organization.id, organization.slug)) {
        Some((Some(id), Some(slug))) => {
            writeln!(output, "owner: {owner} · {} ({id})", visible_text(slug))
        }
        Some((Some(id), None)) => writeln!(output, "owner: {owner} · {id}"),
        Some((None, Some(slug))) => writeln!(output, "owner: {owner} · {}", visible_text(slug)),
        Some((None, None)) | None => writeln!(output, "owner: {owner}"),
    }
}

/// A token's record as a command prints it: its ID, service, owner, state and any next action,
/// organization, version, who connected it and when, and the runners it is authorized for.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct TokenView<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<CredentialReason>,
    id: &'a str,
    service: &'a str,
    owner: CredentialOwner,
    state: CredentialState,
    #[serde(skip_serializing_if = "Option::is_none")]
    next_action: Option<NextAction>,
    custody: CredentialCustody,
    audience: CredentialAudience,
    #[serde(skip_serializing_if = "Option::is_none")]
    organization: Option<OrganizationView<'a>>,
    version: i64,
    connected_by: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    connected_by_name: Option<&'a str>,
    connected_at: &'a str,
    created_at: &'a str,
    authorizations: Vec<TokenAuthorizationView<'a>>,
}

/// A runner a token is authorized for.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct TokenAuthorizationView<'a> {
    id: &'a str,
    runner_id: &'a str,
    runner_name: &'a str,
    organization_id: &'a str,
    created_at: &'a str,
}

impl<'a> TokenAuthorizationView<'a> {
    fn new(authorization: &'a IntegrationTokenAuthorization) -> Self {
        Self {
            id: &authorization.id,
            runner_id: &authorization.runner_id,
            runner_name: &authorization.runner_name,
            organization_id: &authorization.organization_id,
            created_at: &authorization.created_at,
        }
    }
}

impl<'a> TokenView<'a> {
    /// The view of `token`; for an organization's token `slug` is its slug where that is known,
    /// and `connected_by_name` the name the organization's directory gives who connected it.
    fn new(
        token: &'a IntegrationToken,
        slug: Option<&'a str>,
        connected_by_name: Option<&'a str>,
    ) -> Self {
        let organization = match token.owner {
            CredentialOwner::CredentialOwnerMember => None,
            CredentialOwner::CredentialOwnerOrganization => token
                .organization_id
                .as_deref()
                .map(|id| OrganizationView::new(Some(id), slug)),
        };
        Self {
            id: &token.id,
            service: &token.provider,
            owner: token.owner,
            state: token.state,
            reason: token.reason,
            next_action: (token.state == CredentialState::CredentialStateNeedsAttention)
                .then_some(NextAction::Reconnect),
            custody: token.custody,
            audience: token.audience,
            organization,
            version: token.version,
            connected_by: &token.connected_by,
            connected_by_name,
            connected_at: &token.connected_at,
            created_at: &token.created_at,
            authorizations: token
                .authorizations
                .iter()
                .map(TokenAuthorizationView::new)
                .collect(),
        }
    }

    /// Writes the line that states the token's owner and, for an organization's, the
    /// organization.
    fn write_owner(&self, output: &mut impl Write) -> io::Result<()> {
        write_owner(output, self.owner, self.organization.as_ref())
    }

    /// Writes the view's lines of a human report. What Cloud names, a slug, a person and a
    /// runner, is another party's text and is printed visibly; the member's own token is said to
    /// be theirs.
    fn write_human(&self, output: &mut impl Write) -> io::Result<()> {
        writeln!(output, "credential: {}", self.id)?;
        writeln!(output, "service: {}", self.service)?;
        writeln!(output, "state: {}", self.state)?;
        if let Some(reason) = self.reason {
            writeln!(output, "reason: {reason}")?;
        }
        if let Some(action) = self.next_action {
            let action = action.as_str();
            let service = self.service;
            if let Some(organization) = self
                .organization
                .as_ref()
                .and_then(|organization| organization.slug.or(organization.id))
            {
                let organization = visible_text(organization);
                writeln!(
                    output,
                    "next action: {action}: `useful org credential reconnect {service} --org {organization}`"
                )?;
            } else {
                writeln!(
                    output,
                    "next action: {action}: `useful account credential reconnect {service}`"
                )?;
            }
        }
        self.write_owner(output)?;
        writeln!(output, "custody: {}", self.custody)?;
        writeln!(output, "audience: {}", self.audience)?;
        writeln!(output, "version: {}", self.version)?;
        let by = self.connected_by;
        match (self.organization.is_some(), self.connected_by_name) {
            (false, _) => writeln!(output, "connected by: you ({by})")?,
            (true, Some(name)) => writeln!(output, "connected by: {} ({by})", visible_text(name))?,
            (true, None) => writeln!(output, "connected by: {by}")?,
        }
        writeln!(output, "connected at: {}", self.connected_at)?;
        if self.authorizations.is_empty() {
            writeln!(output, "runners: none")?;
        }
        for authorization in &self.authorizations {
            writeln!(
                output,
                "runner: {} ({})",
                visible_text(authorization.runner_name),
                authorization.runner_id
            )?;
        }
        Ok(())
    }
}

/// A token as a command prints it: the record, the slug of its organization where a read gave
/// one, and the name the organization's directory gives who connected it.
pub(in crate::cli) struct ListedToken {
    token: IntegrationToken,
    slug: Option<String>,
    connected_by_name: Option<String>,
}

impl ListedToken {
    /// The member's own token, which they connected: no directory names them.
    pub(in crate::cli) const fn member(token: IntegrationToken) -> Self {
        Self {
            token,
            slug: None,
            connected_by_name: None,
        }
    }

    /// An organization's token, of the organization a command named by `slug`, an ID or a slug,
    /// with who connected it named from `names`, the organization's directory by principal ID.
    pub(in crate::cli) fn organization(
        token: IntegrationToken,
        slug: &str,
        names: &BTreeMap<String, String>,
    ) -> Self {
        Self {
            connected_by_name: names.get(&token.connected_by).cloned(),
            slug: Some(slug.to_owned()),
            token,
        }
    }

    fn view(&self) -> TokenView<'_> {
        TokenView::new(
            &self.token,
            self.slug.as_deref(),
            self.connected_by_name.as_deref(),
        )
    }

    /// Reports the one token `show CREDENTIAL` names, as the one document or a
    /// report.
    pub(in crate::cli) fn write_shown(
        &self,
        deployment: &str,
        json: bool,
    ) -> anyhow::Result<ExitCode> {
        let view = self.view();
        if json {
            write_json(&TokenResult {
                token: Some(view),
                ..TokenResult::new(deployment, "shown")
            })?;
            return Ok(ExitCode::Success);
        }
        let mut stdout = io::stdout().lock();
        writeln!(stdout, "✓ Token credential shown.")?;
        view.write_human(&mut stdout)?;
        writeln!(stdout, "deployment: {deployment}")?;
        stdout.flush()?;
        Ok(ExitCode::Success)
    }
}

/// The tokens a list read, in the order it prints them.
#[derive(Default)]
pub(in crate::cli) struct Tokens(Vec<ListedToken>);

impl Tokens {
    /// The member's own tokens.
    pub(in crate::cli) fn member(tokens: Vec<IntegrationToken>) -> Self {
        Self(tokens.into_iter().map(ListedToken::member).collect())
    }

    /// The tokens of the organization a command named by `slug`, as
    /// [`ListedToken::organization`] names each.
    pub(in crate::cli) fn organization(
        tokens: Vec<IntegrationToken>,
        slug: &str,
        names: &BTreeMap<String, String>,
    ) -> Self {
        Self(
            tokens
                .into_iter()
                .map(|token| ListedToken::organization(token, slug, names))
                .collect(),
        )
    }

    /// Writes each token's section of a human report.
    pub(in crate::cli) fn write_human(&self, output: &mut impl Write) -> io::Result<()> {
        for token in &self.0 {
            writeln!(output, "\n── token credential ──")?;
            token.view().write_human(output)?;
        }
        Ok(())
    }
}

impl Serialize for Tokens {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(self.0.iter().map(ListedToken::view))
    }
}

/// The one document `connect`, `reconnect` and `show` print for a token service: the token
/// connected, replaced or shown, or the refusal that stored nothing.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct TokenResult<'a> {
    schema_version: u8,
    event: &'static str,
    deployment: &'a str,
    outcome: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(rename = "credential")]
    token: Option<TokenView<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    category: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    retry_after: Option<u64>,
}

impl<'a> TokenResult<'a> {
    const fn new(deployment: &'a str, outcome: &'static str) -> Self {
        Self {
            schema_version: 1,
            event: "credential_result",
            deployment,
            outcome,
            token: None,
            category: None,
            retry_after: None,
        }
    }
}

/// Reports the token `connect` stored, or the next version `reconnect` stored where it
/// `replaced` the one held, of the organization `slug` names where one was named.
pub(super) fn write_connected(
    deployment: &str,
    token: &IntegrationToken,
    slug: Option<&str>,
    replaced: bool,
    json: bool,
) -> anyhow::Result<ExitCode> {
    let view = TokenView::new(token, slug, None);
    let outcome = if replaced { "replaced" } else { "connected" };
    if json {
        write_json_line(&TokenResult {
            token: Some(view),
            ..TokenResult::new(deployment, outcome)
        })?;
        return Ok(ExitCode::Success);
    }
    let mut stdout = io::stdout().lock();
    writeln!(stdout, "✓ Token credential {outcome}.")?;
    view.write_human(&mut stdout)?;
    writeln!(stdout, "deployment: {deployment}")?;
    if replaced {
        writeln!(
            stdout,
            "\nA runner authorized for this token credential takes the new version at its next request, \
             within five minutes on a running assignment."
        )?;
    }
    stdout.flush()?;
    Ok(ExitCode::Success)
}

/// Reports a refusal that stored no token: as the command's one document, or on standard error
/// with its remedy.
pub(in crate::cli) fn write_refusal(
    deployment: &str,
    report: &ApiFailureReport,
    json: bool,
) -> anyhow::Result<ExitCode> {
    if json {
        write_json_line(&TokenResult {
            category: report.category,
            retry_after: report.retry_after,
            ..TokenResult::new(deployment, report.outcome)
        })?;
    } else {
        writeln!(
            io::stderr().lock(),
            "{}\n\n{}",
            report.summary,
            report.remedy
        )?;
    }
    Ok(report.class.exit_code())
}

/// The document `disconnect` prints for a token.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RevokedResult<'a> {
    schema_version: u8,
    deployment: &'a str,
    outcome: &'static str,
    #[serde(rename = "credentialId")]
    integration_token_id: &'a str,
    service: &'a str,
    owner: CredentialOwner,
    state: CredentialState,
    custody: CredentialCustody,
    audience: CredentialAudience,
    #[serde(skip_serializing_if = "Option::is_none")]
    organization: Option<OrganizationView<'a>>,
}

/// Reports `token`, of the organization `slug` names where one was named, which `disconnect`
/// erased from Cloud; it stays valid at the service.
pub(in crate::cli) fn write_revoked(
    deployment: &str,
    token: &IntegrationToken,
    slug: Option<&str>,
    json: bool,
) -> anyhow::Result<ExitCode> {
    let view = TokenView::new(token, slug, None);
    if json {
        write_json(&RevokedResult {
            schema_version: 1,
            deployment,
            outcome: "revoked",
            integration_token_id: view.id,
            service: view.service,
            owner: view.owner,
            state: CredentialState::CredentialStateRevoked,
            custody: view.custody,
            audience: view.audience,
            organization: view.organization,
        })?;
        return Ok(ExitCode::Success);
    }
    let mut stdout = io::stdout().lock();
    writeln!(stdout, "✓ Token credential revoked.")?;
    writeln!(stdout, "credential: {}", view.id)?;
    writeln!(stdout, "service: {}", view.service)?;
    writeln!(stdout, "state: revoked")?;
    view.write_owner(&mut stdout)?;
    writeln!(stdout, "custody: {}", view.custody)?;
    writeln!(stdout, "audience: {}", view.audience)?;
    writeln!(stdout, "deployment: {deployment}")?;
    writeln!(
        stdout,
        "\nThis does not end the token at the service. To end it, revoke it there."
    )?;
    stdout.flush()?;
    Ok(ExitCode::Success)
}

/// Writes one indented document, as a token's list, show and revocation print it.
fn write_json(value: &impl Serialize) -> anyhow::Result<()> {
    super::super::write_pretty_json(value).context("write JSON token credential result")
}

/// Writes one compact event line, as `connect` and `reconnect` print theirs.
fn write_json_line(value: &impl Serialize) -> anyhow::Result<()> {
    super::super::write_json_line(value).context("write JSON token credential event")
}
