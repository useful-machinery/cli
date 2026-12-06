use std::collections::BTreeMap;
use std::io::{self, Write};

use anyhow::Context;
use serde::Serialize;

use super::super::super::ApiFailureReport;
use super::super::super::integration_token::Tokens;
use super::binding::{
    ExchangeView, RunnerRemovalView, runner_removals, write_revoked_runners, write_session_note,
};
use super::projection::{GrantRunner, MemberStatus, Provider, grant_binding, project_sign_in};
use super::runner_choice::Runner;
use crate::exit_code::{ExitCode, OutcomeClass};
use useful_api::{
    CredentialAudience, CredentialCustody, CredentialOwner, CredentialReason, CredentialState,
    GrantUse, MemberGrant, MemberGrantFailure, MemberGrantKind, RunnerFailure, RunnerSignIn,
    RunnerSignInRefusal,
};

/// The names the member's other reads give a grant's account: each linked identity's, and
/// each organization's slug, by ID.
#[derive(Default)]
pub(super) struct Accounts {
    pub(super) identities: BTreeMap<String, String>,
    pub(super) organizations: BTreeMap<String, String>,
}

/// Whose account a grant acts as: an OAuth grant's linked identity, or the organization a
/// native grant was imported for, which is all Cloud knows of a coding agent's account.
#[derive(Serialize)]
struct AccountView<'a> {
    kind: &'static str,
    id: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<&'a str>,
}

impl<'a> AccountView<'a> {
    fn new(grant: &'a MemberGrant, accounts: &'a Accounts) -> Self {
        let (kind, id, names) = match grant.kind {
            MemberGrantKind::ProviderCredentialKindOAuth => (
                "identity",
                grant.identity_id.as_deref(),
                &accounts.identities,
            ),
            MemberGrantKind::ProviderCredentialKindNative => (
                "organization",
                grant.organization_id.as_deref(),
                &accounts.organizations,
            ),
        };
        // The client checks that a grant carries the account its kind names.
        let id = id.unwrap_or_default();
        Self {
            kind,
            id,
            name: names.get(id).map(String::as_str),
        }
    }

    fn write_human(&self, output: &mut impl Write) -> io::Result<()> {
        match self.name {
            Some(name) => writeln!(output, "account: {name} ({} {})", self.kind, self.id),
            None => writeln!(output, "account: {} {}", self.kind, self.id),
        }
    }
}

/// A grant as `useful account credential list` presents it: the model's named fields only, enums
/// as their wire strings, so nothing a response adds beyond the model reaches output. The members
/// after `status` are those `show` adds.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(in crate::cli) struct GrantView<'a> {
    id: &'a str,
    provider: &'a str,
    kind: &'static str,
    owner: CredentialOwner,
    #[serde(skip_serializing_if = "Option::is_none")]
    account: Option<AccountView<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    organization_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    runner_id: Option<&'a str>,
    #[serde(skip)]
    organization_name: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    label: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    connected_by: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    connected_by_name: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    connected_at: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    subject: Option<&'a str>,
    state: CredentialState,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<CredentialReason>,
    #[serde(skip_serializing_if = "Option::is_none")]
    resets_at: Option<&'a str>,
    custody: CredentialCustody,
    audience: CredentialAudience,
    generation: i64,
    created_at: &'a str,
    #[serde(flatten)]
    exchange: Option<ExchangeView<'a>>,
    #[serde(flatten)]
    status: Option<MemberStatus>,
    #[serde(flatten)]
    detail: Option<DetailView<'a>>,
}

/// What `useful account credential show` adds for each kind: an OAuth grant's scopes, last use,
/// expiries and the tokens issued from it; a native grant's record, import and removals.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DetailView<'a> {
    #[serde(skip)]
    stored_oauth: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    scopes: Option<&'a [String]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    last_used_at: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    access_expires_at: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    refresh_expires_at: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    record_schema_version: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    key_version: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    imported_at: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    revoked_at: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    removals: Option<Vec<RunnerRemovalView<'a>>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    uses: Option<Vec<UseView<'a>>>,
}

/// One token issued from an OAuth grant: where it went and when, never the token.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct UseView<'a> {
    id: &'a str,
    run_id: &'a str,
    assignment_id: &'a str,
    organization_id: &'a str,
    issued_at: &'a str,
}

impl<'a> UseView<'a> {
    fn new(issued: &'a GrantUse) -> Self {
        Self {
            id: &issued.id,
            run_id: &issued.run_id,
            assignment_id: &issued.assignment_id,
            organization_id: &issued.organization_id,
            issued_at: &issued.issued_at,
        }
    }

    fn write_human(&self, output: &mut impl Write) -> io::Result<()> {
        writeln!(output, "  use: {}", self.id)?;
        writeln!(output, "    issued: {}", self.issued_at)?;
        writeln!(output, "    run: {}", self.run_id)?;
        writeln!(output, "    assignment: {}", self.assignment_id)?;
        writeln!(output, "    organization: {}", self.organization_id)
    }
}

impl<'a> DetailView<'a> {
    fn new(grant: &'a MemberGrant) -> Self {
        Self {
            stored_oauth: grant.kind == MemberGrantKind::ProviderCredentialKindOAuth
                && grant.custody == CredentialCustody::CredentialCustodyStored,
            scopes: grant.scopes.as_deref(),
            last_used_at: grant.last_used_at.as_deref(),
            access_expires_at: grant.access_expires_at.as_deref(),
            refresh_expires_at: grant.refresh_expires_at.as_deref(),
            record_schema_version: grant.record_schema_version,
            key_version: grant.key_version,
            imported_at: grant.imported_at.as_deref(),
            revoked_at: grant.revoked_at.as_deref(),
            removals: (grant.kind == MemberGrantKind::ProviderCredentialKindNative)
                .then(|| grant.removals.as_deref().map(runner_removals))
                .flatten(),
            uses: None,
        }
    }

    fn write_human(&self, output: &mut impl Write) -> io::Result<()> {
        if self.stored_oauth {
            writeln!(
                output,
                "A runner receives a durable token. {}",
                super::confirmation::OAUTH_REVOKE[0]
            )?;
        }
        match self.scopes {
            Some([]) => writeln!(output, "scopes: none")?,
            Some(scopes) => writeln!(output, "scopes: {}", scopes.join(", "))?,
            None => {}
        }
        for (key, value) in [
            ("last used", self.last_used_at),
            ("access expires", self.access_expires_at),
            ("refresh expires", self.refresh_expires_at),
            ("imported", self.imported_at),
            ("revoked", self.revoked_at),
        ] {
            if let Some(value) = value {
                writeln!(output, "{key}: {value}")?;
            }
        }
        Ok(())
    }
}

impl<'a> GrantView<'a> {
    /// The credential and its state, with additional details for `show`.
    fn new(grant: &'a MemberGrant, accounts: &'a Accounts, detail: bool) -> Self {
        let organization_name = grant
            .organization_id
            .as_deref()
            .filter(|_| grant.kind == MemberGrantKind::ProviderCredentialKindOAuth)
            .map(|id| accounts.organizations.get(id).map_or(id, String::as_str));
        Self::project(
            grant,
            Some(AccountView::new(grant, accounts)),
            organization_name,
            None,
            detail,
        )
    }

    pub(in crate::cli) fn organization(
        grant: &'a MemberGrant,
        directory: &'a BTreeMap<String, String>,
        detail: bool,
    ) -> Self {
        Self::project(
            grant,
            None,
            grant.organization_id.as_deref(),
            grant
                .connected_by
                .as_deref()
                .and_then(|id| directory.get(id).map(String::as_str)),
            detail,
        )
    }

    fn project(
        grant: &'a MemberGrant,
        account: Option<AccountView<'a>>,
        organization_name: Option<&'a str>,
        connected_by_name: Option<&'a str>,
        detail: bool,
    ) -> Self {
        let binding = grant_binding(grant);
        let organization_id = match grant.kind {
            MemberGrantKind::ProviderCredentialKindOAuth => grant.organization_id.as_deref(),
            MemberGrantKind::ProviderCredentialKindNative => None,
        };
        Self {
            id: &grant.id,
            provider: grant.provider.as_str(),
            kind: grant.kind.as_str(),
            owner: grant.owner,
            account,
            organization_id,
            runner_id: grant.runner_id.as_deref(),
            organization_name,
            label: grant.label.as_deref(),
            connected_by: grant.connected_by.as_deref(),
            connected_by_name,
            connected_at: grant.connected_at.as_deref(),
            subject: grant.subject.as_deref(),
            state: grant.state,
            reason: grant.reason,
            resets_at: grant
                .resets_at
                .as_deref()
                .or_else(|| binding.as_ref().and_then(GrantRunner::resets_at)),
            custody: grant.custody,
            audience: grant.audience,
            generation: grant.generation,
            created_at: &grant.created_at,
            status: (grant.state != CredentialState::CredentialStateRevoked)
                .then(|| MemberStatus::for_grant(grant, binding.as_ref())),
            exchange: binding.as_ref().map(ExchangeView::credential),
            detail: detail.then(|| DetailView::new(grant)),
        }
    }

    pub(in crate::cli) fn write_human(&self, output: &mut impl Write) -> io::Result<()> {
        writeln!(output, "credential: {}", self.id)?;
        writeln!(output, "provider: {}", self.provider)?;
        writeln!(output, "kind: {}", self.kind)?;
        if let Some(account) = &self.account {
            account.write_human(output)?;
        }
        if let Some(name) = self.organization_name {
            writeln!(output, "organization: {name}")?;
        }
        if let Some(runner) = self.runner_id {
            writeln!(output, "runner: {runner}")?;
            if let Some(exchange) = &self.exchange {
                exchange.write_human(output, "  ", self.detail.is_some())?;
            }
            if let Some(status) = &self.status {
                status.write_human(output, "  ")?;
            }
        } else if let Some(status) = &self.status {
            status.write_human(output, "")?;
        }
        if let Some(label) = self.label {
            writeln!(output, "label: {label}")?;
        }
        writeln!(output, "state: {}", self.state)?;
        if let Some(reason) = self.reason {
            writeln!(output, "reason: {reason}")?;
        }
        writeln!(output, "owner: {}", self.owner)?;
        writeln!(output, "custody: {}", self.custody)?;
        writeln!(output, "audience: {}", self.audience)?;
        writeln!(output, "generation: {}", self.generation)?;
        writeln!(output, "created: {}", self.created_at)?;
        if let Some(id) = self.connected_by {
            match self.connected_by_name {
                Some(name) => writeln!(output, "connected by: {name} ({id})")?,
                None => writeln!(output, "connected by: {id}")?,
            }
        }
        if let Some(connected_at) = self.connected_at {
            writeln!(output, "connected: {connected_at}")?;
        }
        if let Some(subject) = self.subject {
            writeln!(output, "subject: {subject}")?;
        }
        if let Some(detail) = &self.detail {
            detail.write_human(output)?;
        }
        let removals = self
            .detail
            .as_ref()
            .and_then(|detail| detail.removals.as_deref())
            .unwrap_or_default();
        if !removals.is_empty() {
            writeln!(output, "removals: {}", removals.len())?;
            for removal in removals {
                removal.write_human(output)?;
            }
        }
        match self
            .detail
            .as_ref()
            .and_then(|detail| detail.uses.as_deref())
        {
            Some([]) => writeln!(output, "uses: none")?,
            Some(uses) => {
                writeln!(output, "uses: {}", uses.len())?;
                for issued in uses {
                    issued.write_human(output)?;
                }
            }
            None => {}
        }
        Ok(())
    }
}

/// A provider the member holds no unrevoked grant of, with the status that names how to make
/// one.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct NotConnectedView<'a> {
    provider: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    organization_id: Option<&'a str>,
    #[serde(flatten)]
    status: MemberStatus,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ListResult<'a> {
    schema_version: u8,
    deployment: &'a str,
    outcome: &'static str,
    #[serde(rename = "providerCredentials")]
    grants: &'a [GrantView<'a>],
    #[serde(rename = "tokenCredentials")]
    tokens: &'a Tokens,
    secrets: &'a Tokens,
    runner_sign_ins: &'a [SignInView<'a>],
    not_connected: &'a [NotConnectedView<'a>],
}

pub(super) struct Listed<'a> {
    pub(super) grants: &'a [MemberGrant],
    pub(super) tokens: &'a Tokens,
    pub(super) secrets: &'a Tokens,
    pub(super) sign_ins: &'a [RunnerSignIn],
    pub(super) providers: &'a [Provider<'a>],
    pub(super) accounts: &'a Accounts,
}

/// Writes the member's unrevoked grants, tokens, secrets and visible sign-ins, then the
/// providers for which the member holds no credential.
pub(super) fn write_list(
    deployment: &str,
    listed: Listed<'_>,
    json: bool,
) -> anyhow::Result<ExitCode> {
    let Listed {
        grants,
        tokens,
        secrets,
        sign_ins,
        providers,
        accounts,
    } = listed;
    let views: Vec<_> = grants
        .iter()
        .map(|grant| GrantView::new(grant, accounts, false))
        .collect();
    let runner_sign_ins: Vec<_> = sign_ins.iter().map(SignInView::new).collect();
    let not_connected: Vec<_> = providers
        .iter()
        .filter(|provider| {
            if provider.name() == "claude_code" {
                runner_sign_ins.is_empty()
            } else {
                !grants.iter().any(|grant| provider.has_grant(grant))
            }
        })
        .map(|provider| {
            let organization_id = provider.organization_id();
            let slug = organization_id
                .and_then(|id| accounts.organizations.get(id))
                .map(String::as_str);
            NotConnectedView {
                provider: provider.name(),
                organization_id,
                status: provider.not_connected_with_organization(slug),
            }
        })
        .collect();
    if json {
        write_json(&ListResult {
            schema_version: 1,
            deployment,
            outcome: "listed",
            grants: &views,
            tokens,
            secrets,
            runner_sign_ins: &runner_sign_ins,
            not_connected: &not_connected,
        })?;
        return Ok(ExitCode::Success);
    }
    let mut stdout = io::stdout().lock();
    writeln!(stdout, "✓ Credentials listed.")?;
    writeln!(stdout, "deployment: {deployment}")?;
    writeln!(stdout, "count: {}", views.len())?;
    for view in &views {
        writeln!(stdout, "\n── credential ──")?;
        view.write_human(&mut stdout)?;
    }
    tokens.write_human(&mut stdout)?;
    secrets.write_human(&mut stdout)?;
    for view in &runner_sign_ins {
        writeln!(stdout, "\n── runner sign-in ──")?;
        view.write_human(&mut stdout)?;
    }
    if !not_connected.is_empty() {
        writeln!(stdout, "\n── not connected ──")?;
    }
    for provider in &not_connected {
        writeln!(stdout, "{}", provider.provider)?;
        provider.status.write_human(&mut stdout, "  ")?;
    }
    stdout.flush()?;
    Ok(ExitCode::Success)
}

#[derive(Serialize)]
struct SignInView<'a> {
    #[serde(flatten)]
    record: &'a RunnerSignIn,
    #[serde(flatten)]
    status: MemberStatus,
}

impl<'a> SignInView<'a> {
    fn new(record: &'a RunnerSignIn) -> Self {
        Self {
            record,
            status: project_sign_in(record),
        }
    }

    fn write_human(&self, output: &mut impl Write) -> io::Result<()> {
        let sign_in = self.record;
        writeln!(output, "sign-in: {}", sign_in.id)?;
        writeln!(output, "provider: {}", sign_in.provider)?;
        writeln!(
            output,
            "runner: {} ({})",
            sign_in.runner_name, sign_in.runner_id
        )?;
        writeln!(output, "owner: {}", sign_in.owner)?;
        writeln!(output, "custody: {}", sign_in.custody)?;
        writeln!(output, "audience: {}", sign_in.audience)?;
        writeln!(output, "state: {}", sign_in.state)?;
        if let Some(reason) = sign_in.reason {
            writeln!(output, "reason: {reason}")?;
        }
        if let Some(removal) = &sign_in.removal {
            writeln!(output, "removal: {}", removal.state.as_str())?;
        }
        self.status.write_human(output, "")
    }
}

pub(super) fn write_sign_in(
    deployment: &str,
    record: &RunnerSignIn,
    outcome: &str,
    heading: &str,
    json: bool,
) -> anyhow::Result<ExitCode> {
    let view = SignInView::new(record);
    if json {
        write_json(&serde_json::json!({
            "schemaVersion": 1, "deployment": deployment, "outcome": outcome, "signIn": view,
        }))?;
    } else {
        let mut stdout = io::stdout().lock();
        writeln!(stdout, "✓ {heading}")?;
        view.write_human(&mut stdout)?;
        writeln!(stdout, "deployment: {deployment}")?;
        stdout.flush()?;
    }
    Ok(ExitCode::Success)
}

pub(super) fn write_ambiguous_sign_ins(
    deployment: &str,
    sign_ins: &[RunnerSignIn],
    family: Family,
    json: bool,
) -> anyhow::Result<ExitCode> {
    if json {
        let sign_ins: Vec<_> = sign_ins
            .iter()
            .map(|record| {
                serde_json::json!({
                    "id": record.id, "runnerId": record.runner_id, "runnerName": record.runner_name,
                })
            })
            .collect();
        let result = serde_json::json!({
            "schemaVersion": 1, "deployment": deployment, "outcome": "credential_ambiguous",
            "provider": "claude_code", "runnerSignIns": sign_ins,
        });
        match family {
            Family::Document => write_json(&result)?,
            Family::Events => write_json_line(&result)?,
        }
    } else {
        let mut stderr = io::stderr().lock();
        writeln!(stderr, "error: claude_code names several sign-ins:")?;
        for record in sign_ins {
            writeln!(
                stderr,
                "  {} on {} ({})",
                record.id, record.runner_name, record.runner_id
            )?;
        }
        writeln!(
            stderr,
            "\nName a sign-in by its ID or select its runner with --runner RUNNER."
        )?;
    }
    Ok(ExitCode::UsageError)
}

pub(super) fn write_missing_sign_in(
    deployment: &str,
    runner: Option<&str>,
    family: Family,
    json: bool,
) -> anyhow::Result<ExitCode> {
    let chosen = runner.map(|name| format!(" on {name}")).unwrap_or_default();
    let runner = runner.unwrap_or("RUNNER");
    let report = ApiFailureReport::new(
        "credential_not_found",
        format!("error: you have no matching Claude Code sign-in{chosen}"),
        format!(
            "Start a sign-in:\n  useful account credential connect claude_code --runner {runner}"
        ),
        OutcomeClass::GeneralFailure,
    );
    family.write(deployment, &report, json)
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct GrantResult<'a> {
    schema_version: u8,
    deployment: &'a str,
    outcome: &'static str,
    #[serde(rename = "credential")]
    grant: &'a GrantView<'a>,
}

/// Writes one grant in detail, with the tokens issued from it, newest first, when it is an OAuth
/// grant.
pub(super) fn write_grant(
    deployment: &str,
    grant: &MemberGrant,
    accounts: &Accounts,
    uses: Option<&[GrantUse]>,
    json: bool,
) -> anyhow::Result<ExitCode> {
    let mut view = GrantView::new(grant, accounts, true);
    if let Some(detail) = &mut view.detail {
        detail.uses = uses.map(|uses| uses.iter().map(UseView::new).collect());
    }
    view.write_shown(deployment, json)
}

impl GrantView<'_> {
    pub(in crate::cli) fn write_shown(
        &self,
        deployment: &str,
        json: bool,
    ) -> anyhow::Result<ExitCode> {
        if json {
            write_json(&GrantResult {
                schema_version: 1,
                deployment,
                outcome: "shown",
                grant: self,
            })?;
            return Ok(ExitCode::Success);
        }
        let mut stdout = io::stdout().lock();
        writeln!(stdout, "✓ Credential shown.")?;
        self.write_human(&mut stdout)?;
        writeln!(stdout, "deployment: {deployment}")?;
        stdout.flush()?;
        Ok(ExitCode::Success)
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AmbiguousResult<'a> {
    schema_version: u8,
    deployment: &'a str,
    outcome: &'static str,
    provider: &'a str,
    #[serde(rename = "credentialIds")]
    grant_ids: &'a [String],
}

/// Refuses a provider name that names several unrevoked grants, naming them: a command does
/// not choose between them. A command whose JSON is newline-delimited events, `streaming`,
/// prints the document as one line.
pub(super) fn write_ambiguous(
    deployment: &str,
    provider: &str,
    ids: &[String],
    example: impl FnOnce(&str) -> String,
    json: bool,
    streaming: bool,
) -> anyhow::Result<ExitCode> {
    if json {
        let result = AmbiguousResult {
            schema_version: 1,
            deployment,
            outcome: "credential_ambiguous",
            provider,
            grant_ids: ids,
        };
        if streaming {
            write_json_line(&result)?;
        } else {
            write_json(&result)?;
        }
    } else {
        let mut stderr = io::stderr().lock();
        writeln!(
            stderr,
            "error: you hold {} credentials of {provider}: {}\n\nName one by its ID, for example:\n  {}",
            ids.len(),
            ids.join(", "),
            example(ids.first().map_or("CREDENTIAL", String::as_str)),
        )?;
    }
    Ok(ExitCode::UsageError)
}

/// A runner a command names in place of acting; a runner it found no registration of is named
/// by its ID alone.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct OfferedRunnerView<'a> {
    id: &'a str,
    name: &'a str,
    pool: &'a str,
    connectivity: &'a str,
    mode: &'a str,
    organization_id: &'a str,
}

impl<'a> OfferedRunnerView<'a> {
    fn new(runner: &'a Runner) -> Self {
        let registration = &runner.registration;
        Self {
            id: &runner.id,
            name: &registration.name,
            pool: &registration.pool,
            connectivity: &registration.connectivity,
            mode: &registration.mode,
            organization_id: &runner.organization_id,
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RunnerRequiredResult<'a> {
    schema_version: u8,
    deployment: &'a str,
    outcome: &'static str,
    runners: Vec<OfferedRunnerView<'a>>,
}

/// Refuses an ambiguous runner name with exit 2 and lists each runner and its organization.
/// Under `--json`, writes one document with outcome `runner_required`.
pub(super) fn write_runner_required(
    deployment: &str,
    runners: &[Runner],
    diagnostic: &str,
    example: &str,
    json: bool,
) -> anyhow::Result<ExitCode> {
    if json {
        write_json(&RunnerRequiredResult {
            schema_version: 1,
            deployment,
            outcome: RUNNER_REQUIRED,
            runners: runners.iter().map(OfferedRunnerView::new).collect(),
        })?;
    } else {
        write_runner_lines(runners, diagnostic, example)?;
    }
    Ok(ExitCode::UsageError)
}

pub(super) const RUNNER_REQUIRED: &str = "runner_required";

/// Refuses `useful account credential connect --workflow --runner NAME` for a name several runners
/// have, as [`write_runner_required`] refuses it, but under `--json` as the summary event that ends
/// the command's stream, naming the runners.
pub(super) fn write_create_runner_required(
    deployment: &str,
    runners: &[Runner],
    diagnostic: &str,
    example: &str,
    json: bool,
) -> anyhow::Result<ExitCode> {
    if json {
        write_json_line(&CreateSummary {
            runners: runners.iter().map(OfferedRunnerView::new).collect(),
            ..CreateSummary::new(deployment, RUNNER_REQUIRED)
        })?;
    } else {
        write_runner_lines(runners, diagnostic, example)?;
    }
    Ok(ExitCode::UsageError)
}

/// `diagnostic`, then each runner on its line, then `example`, on standard error.
fn write_runner_lines(runners: &[Runner], diagnostic: &str, example: &str) -> io::Result<()> {
    let mut stderr = io::stderr().lock();
    writeln!(stderr, "error: {diagnostic}")?;
    for runner in runners {
        writeln!(stderr, "  {}", runner.line())?;
    }
    writeln!(stderr, "\nName one by its ID, for example:\n  {example}")
}

/// How a command prints a refusal: as the one document of a grant leaf, or as the summary event
/// that ends the stream of `useful account credential connect`.
#[derive(Clone, Copy)]
pub(in crate::cli) enum Family {
    Document,
    Events,
}

impl Family {
    /// Prints `report` as this family prints a refusal, returning its exit status.
    pub(super) fn write(
        self,
        deployment: &str,
        report: &ApiFailureReport,
        json: bool,
    ) -> anyhow::Result<ExitCode> {
        match self {
            Self::Document => report.write(deployment, json),
            Self::Events => write_create_refusal(deployment, report, json),
        }
    }
}

/// A failed read of the runner registrations `useful account credential connect --workflow --runner`
/// looks a name up among, as the summary event of its stream reports it; the grant leaves print
/// the runner commands' own document instead.
pub(super) fn runner_report(deployment: &str, failure: &RunnerFailure) -> ApiFailureReport {
    const SUBJECT: &str = "runner";
    match failure {
        RunnerFailure::Unauthenticated => ApiFailureReport::unauthenticated(SUBJECT),
        RunnerFailure::Forbidden => ApiFailureReport::forbidden(SUBJECT),
        RunnerFailure::RateLimited => ApiFailureReport::rate_limited(SUBJECT, None),
        RunnerFailure::Unreachable(category) => {
            ApiFailureReport::unreachable(deployment, *category)
        }
        RunnerFailure::NotFound => ApiFailureReport::new(
            "not_found",
            "error: an organization of yours was not found when its runners were read",
            "List your organizations:\n  useful org list",
            OutcomeClass::GeneralFailure,
        ),
        // A registration list is answered with none of the others; one that is was not read
        // as the contract has it.
        RunnerFailure::InvalidInput
        | RunnerFailure::LookupLimitReached
        | RunnerFailure::NameUnavailable
        | RunnerFailure::QuantityLimitReached
        | RunnerFailure::IdempotencyConflict
        | RunnerFailure::CredentialLimit
        | RunnerFailure::ActivationUnavailable
        | RunnerFailure::CredentialTransitionUnavailable
        | RunnerFailure::PoolMoveUnavailable
        | RunnerFailure::PoolPersonal
        | RunnerFailure::PoolPersonalUnavailable
        | RunnerFailure::PersonalPoolNotFound
        | RunnerFailure::DeletionUnavailable(_)
        | RunnerFailure::Protocol => ApiFailureReport::invalid_response(SUBJECT),
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RevokeResult<'a> {
    schema_version: u8,
    deployment: &'a str,
    outcome: &'static str,
    #[serde(rename = "credentialId")]
    grant_id: &'a str,
    provider: &'a str,
    kind: &'static str,
    // A native grant's, absent when the read after the revocation failed.
    #[serde(skip_serializing_if = "Option::is_none")]
    removals: Option<Vec<RunnerRemovalView<'a>>>,
}

/// Reports a revocation. For a native grant, `after` is the grant read after it,
/// `Some(None)` when that read failed, which leaves the revocation done. The result lists
/// each runner's removal state and stop.
pub(in crate::cli) fn write_revoke(
    deployment: &str,
    grant: &MemberGrant,
    after: Option<Option<&MemberGrant>>,
    json: bool,
) -> anyhow::Result<ExitCode> {
    let removals = after
        .flatten()
        .and_then(|after| after.removals.as_deref())
        .map(runner_removals);
    if json {
        write_json(&RevokeResult {
            schema_version: 1,
            deployment,
            outcome: "revoked",
            grant_id: &grant.id,
            provider: grant.provider.as_str(),
            kind: grant.kind.as_str(),
            removals,
        })?;
        return Ok(ExitCode::Success);
    }
    let mut stdout = io::stdout().lock();
    writeln!(stdout, "✓ Credential revoked.")?;
    writeln!(stdout, "credential: {}", grant.id)?;
    writeln!(stdout, "provider: {}", grant.provider.as_str())?;
    writeln!(stdout, "kind: {}", grant.kind.as_str())?;
    writeln!(stdout, "deployment: {deployment}")?;
    if let Some(after) = after {
        match removals.as_deref() {
            Some(removals) if !removals.is_empty() => write_revoked_runners(&mut stdout, removals)?,
            None if after.is_none() => writeln!(
                stdout,
                "\nTo see which runners have confirmed removing it:\n  useful account credential show {}",
                grant.id
            )?,
            _ => {}
        }
        write_session_note(&mut stdout)?;
    }
    stdout.flush()?;
    Ok(ExitCode::Success)
}

/// A grant operation's failure as the member reads it: each refusal of a grant or runner name
/// with exit status 1 and its remedy.
pub(in crate::cli) fn report(deployment: &str, failure: &MemberGrantFailure) -> ApiFailureReport {
    const SUBJECT: &str = "credential";
    let refused = |outcome, summary: &str, remedy: &str| {
        ApiFailureReport::new(outcome, summary, remedy, OutcomeClass::GeneralFailure)
    };
    match failure {
        MemberGrantFailure::Unauthenticated => ApiFailureReport::unauthenticated(SUBJECT),
        MemberGrantFailure::Forbidden => ApiFailureReport::forbidden(SUBJECT),
        MemberGrantFailure::InvalidInput => refused(
            "invalid_input",
            "error: credential request rejected by the deployment",
            "Check the credential and runner IDs.",
        ),
        MemberGrantFailure::IdempotencyConflict => ApiFailureReport::idempotency_conflict(SUBJECT),
        MemberGrantFailure::ProviderUnavailable => refused(
            "provider_unavailable",
            "error: this deployment does not serve credentials of that provider",
            "Ask the deployment operator which providers it serves credentials for.",
        ),
        MemberGrantFailure::GrantNotFound => refused(
            "credential_not_found",
            "error: credential not found among your unrevoked credentials",
            "List your credentials:\n  useful account credential list",
        ),
        MemberGrantFailure::OrganizationNotFound => refused(
            "organization_not_found",
            "error: organization not found among your active memberships",
            "List your organizations:\n  useful org list",
        ),
        MemberGrantFailure::MaterialInvalid => refused(
            "material_invalid",
            "error: the deployment did not accept the login",
            "Import a Codex auth.json unchanged.",
        ),
        MemberGrantFailure::LimitReached => refused(
            "limit_reached",
            "error: you hold the most credentials of coding agents this organization allows",
            "Revoke one you no longer use:\n  useful account credential disconnect CREDENTIAL --yes",
        ),
        MemberGrantFailure::RunnerNotFound => refused(
            "runner_not_found",
            "error: runner not found in an organization this credential can serve",
            "List the organization's runners and use a runner ID:\n  useful runner list --org ORG",
        ),
        MemberGrantFailure::RunnerHoldsLogin => refused(
            "runner_holds_login",
            "error: you already hold a Codex login on that runner",
            "Find it with `useful account credential list` and sign in again:\n  useful account credential reconnect CREDENTIAL",
        ),
        MemberGrantFailure::RunnerStepsNotIsolated => refused(
            "runner_steps_not_isolated",
            "error: the runner does not isolate steps and is outside your personal pool",
            "Use a runner in your personal pool, or check step isolation on the runner's host:\n  useful runner doctor --check execution.step-isolation",
        ),
        MemberGrantFailure::IntegrationTokenInvalid => refused(
            "credential_invalid",
            "error: the deployment did not accept the token",
            "Give the token the service issued, unchanged: 1 to 4096 printable characters with no space.",
        ),
        MemberGrantFailure::IntegrationTokenExists => refused(
            "credential_exists",
            "error: a token credential for this service is already connected",
            "Store its next version instead:\n  useful account credential reconnect CREDENTIAL",
        ),
        MemberGrantFailure::IntegrationTokenNotFound => refused(
            "credential_not_found",
            "error: token credential not found",
            "List your credentials:\n  useful account credential list",
        ),
        MemberGrantFailure::IntegrationTokenRunnerNotFound => refused(
            "runner_not_found",
            "error: runner not found in an organization this token credential can serve",
            "List the organization's runners and use a runner ID:\n  useful runner list --org ORG",
        ),
        MemberGrantFailure::RunnerSignInRefused(refusal) => match refusal {
            RunnerSignInRefusal::RunnerUnavailable => refused(
                "runner_unavailable",
                "error: the runner is disconnected, uses host credential mode, or does not isolate steps outside your personal pool",
                "Check the runner's connection, credential mode and pool:\n  useful runner show RUNNER\nCheck step isolation on the runner's host:\n  useful runner doctor --check execution.step-isolation",
            ),
            RunnerSignInRefusal::SessionConflict => refused(
                "sign_in_in_progress",
                "error: the runner sign-in session conflicts with the request",
                "An open session ends when finished or ten minutes after it started.",
            ),
            RunnerSignInRefusal::SessionNotFound => refused(
                "session_not_found",
                "error: runner sign-in session not found",
                "Start a new sign-in on the runner.",
            ),
        },
        MemberGrantFailure::RateLimited { retry_after } => {
            ApiFailureReport::rate_limited(SUBJECT, *retry_after)
        }
        MemberGrantFailure::Unreachable { category } => {
            ApiFailureReport::unreachable(deployment, *category)
        }
        MemberGrantFailure::ProviderRowRefused(_) | MemberGrantFailure::InvalidResponse { .. } => {
            ApiFailureReport::invalid_response(SUBJECT)
        }
    }
}

/// A grant operation's failure where it acted on a secret: the stored-record refusals in a
/// secret's words, and any other as [`report`] reads it.
pub(in crate::cli) fn secret_report(
    deployment: &str,
    failure: &MemberGrantFailure,
) -> ApiFailureReport {
    let refused = |outcome: &'static str, summary: &str, remedy: &str| {
        ApiFailureReport::new(outcome, summary, remedy, OutcomeClass::GeneralFailure)
    };
    match failure {
        MemberGrantFailure::IntegrationTokenInvalid => refused(
            "credential_invalid",
            "error: the deployment did not accept the secret value",
            "Give the secret value unchanged: 1 to 4096 printable characters with no space.",
        ),
        MemberGrantFailure::IntegrationTokenExists => refused(
            "credential_exists",
            "error: a secret under this key is already connected",
            "Store its next version instead:\n  useful account credential reconnect --secret KEY",
        ),
        MemberGrantFailure::IntegrationTokenNotFound => refused(
            "credential_not_found",
            "error: secret not found",
            "List your credentials:\n  useful account credential list",
        ),
        MemberGrantFailure::IntegrationTokenRunnerNotFound => refused(
            "runner_not_found",
            "error: runner not found in an organization this secret can serve",
            "List the organization's runners and use a runner ID:\n  useful runner list --org ORG",
        ),
        _ => report(deployment, failure),
    }
}

/// A failure of `connect` or `reconnect` on the member's secret under `key`: a refusal of the
/// member, a secret stored meanwhile with the `reconnect` that stores its next version, and any
/// other as [`secret_report`] reads it.
pub(super) fn secret_store_report(
    deployment: &str,
    failure: &MemberGrantFailure,
    key: &str,
) -> ApiFailureReport {
    match failure {
        MemberGrantFailure::Forbidden => ApiFailureReport::forbidden("credential"),
        MemberGrantFailure::IntegrationTokenExists => ApiFailureReport::new(
            "credential_exists",
            format!("error: a {key} secret was connected while this command ran"),
            format!(
                "Store the next version of your secret instead:\n  \
                 useful account credential reconnect --secret {key}"
            ),
            OutcomeClass::GeneralFailure,
        ),
        _ => secret_report(deployment, failure),
    }
}

/// A failure of `connect` or `reconnect` on the member's token of `service`: a refusal of the
/// member, a token stored meanwhile with the `reconnect` that stores its next version, and any
/// other as a grant's.
pub(super) fn token_report(
    deployment: &str,
    failure: &MemberGrantFailure,
    service: &str,
) -> ApiFailureReport {
    match failure {
        MemberGrantFailure::Forbidden => ApiFailureReport::forbidden("credential"),
        MemberGrantFailure::IntegrationTokenExists => ApiFailureReport::new(
            "credential_exists",
            format!("error: a {service} token credential was connected while this command ran"),
            format!(
                "Store the next version of your token credential instead:\n  \
                 useful account credential reconnect {service}"
            ),
            OutcomeClass::GeneralFailure,
        ),
        _ => report(deployment, failure),
    }
}

/// Reports a failure of an operation on a secret, as [`failure`] reports a grant's.
pub(super) fn secret_failure(
    deployment: &str,
    failure: &MemberGrantFailure,
    json: bool,
) -> anyhow::Result<ExitCode> {
    secret_report(deployment, failure).write(deployment, json)
}

/// Reports a grant operation's failure with the remedy a member can act on; `useful workflow
/// doctor` ends with it too when its grants read fails.
pub(in crate::cli) fn failure(
    deployment: &str,
    failure: &MemberGrantFailure,
    json: bool,
) -> anyhow::Result<ExitCode> {
    report(deployment, failure).write(deployment, json)
}

/// The one event `useful account credential connect` and `reconnect` print for a coding agent's login:
/// the grant it imported or replaced, or the refusal that stored nothing.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ImportEvent<'a> {
    schema_version: u8,
    event: &'static str,
    deployment: &'a str,
    outcome: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(rename = "credential")]
    grant: Option<GrantView<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    category: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    retry_after: Option<u64>,
}

impl<'a> ImportEvent<'a> {
    const fn new(deployment: &'a str, outcome: &'static str) -> Self {
        Self {
            schema_version: 1,
            event: "import_result",
            deployment,
            outcome,
            grant: None,
            category: None,
            retry_after: None,
        }
    }
}

/// Writes the native grant `useful account credential connect` imported, or the one `useful
/// account credential reconnect` stored the next generation of, `replaced`.
pub(super) fn write_imported(
    deployment: &str,
    grant: &MemberGrant,
    replaced: bool,
    json: bool,
) -> anyhow::Result<ExitCode> {
    let accounts = Accounts::default();
    let view = GrantView::new(grant, &accounts, false);
    let outcome = if replaced { "replaced" } else { "imported" };
    if json {
        write_json_line(&ImportEvent {
            grant: Some(view),
            ..ImportEvent::new(deployment, outcome)
        })?;
        return Ok(ExitCode::Success);
    }
    let mut stdout = io::stdout().lock();
    writeln!(stdout, "✓ Credential {outcome}.")?;
    view.write_human(&mut stdout)?;
    writeln!(stdout, "deployment: {deployment}")?;
    stdout.flush()?;
    Ok(ExitCode::Success)
}

/// Reports a refusal that stored no coding agent's login: as the command's one JSON event, or
/// on standard error with its remedy.
pub(super) fn write_import_refusal(
    deployment: &str,
    report: &ApiFailureReport,
    json: bool,
) -> anyhow::Result<ExitCode> {
    if json {
        write_json_line(&ImportEvent {
            category: report.category,
            retry_after: report.retry_after,
            ..ImportEvent::new(deployment, report.outcome)
        })?;
    } else {
        let mut stderr = io::stderr().lock();
        writeln!(stderr, "{}\n\n{}", report.summary, report.remedy)?;
    }
    Ok(report.class.exit_code())
}

/// The outcome of a provider `useful account credential connect --workflow` passes over because
/// every grant the member holds of it needs reconnecting.
pub(super) const NEEDS_ATTENTION: &str = "needs_attention";

/// Names on standard error the provider whose sign-in `useful account credential connect` runs
/// next, so the member knows whose prompt follows, and in a report parts it from the one `after`
/// another provider's sign-in printed.
pub(super) fn write_provider_heading(
    provider: &str,
    after: bool,
    json: bool,
) -> anyhow::Result<()> {
    if after && !json {
        let mut stdout = io::stdout().lock();
        writeln!(stdout)?;
        stdout.flush()?;
    }
    let mut stderr = io::stderr().lock();
    writeln!(stderr, "── {provider} ──")?;
    stderr.flush()?;
    Ok(())
}

/// One provider's entry in the summary of `useful account credential connect` without a provider.
#[derive(Serialize)]
struct CreateOutcome<'a> {
    provider: &'a str,
    outcome: &'static str,
}

/// The event that ends `useful account credential connect` without a provider: how the command ended and
/// one outcome per provider it signed in to, or the refusal that started none.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CreateSummary<'a> {
    schema_version: u8,
    event: &'static str,
    deployment: &'a str,
    outcome: &'static str,
    providers: Vec<CreateOutcome<'a>>,
    /// The runners a name passed to `--runner` names, when it names several.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    runners: Vec<OfferedRunnerView<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    category: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    retry_after: Option<u64>,
}

impl<'a> CreateSummary<'a> {
    const fn new(deployment: &'a str, outcome: &'static str) -> Self {
        Self {
            schema_version: 1,
            event: "summary",
            deployment,
            outcome,
            providers: Vec::new(),
            runners: Vec::new(),
            category: None,
            retry_after: None,
        }
    }
}

/// The providers `useful account credential connect` without `PROVIDER` chose among, and the command that
/// ran the choice, as its report names them.
#[derive(Clone, Copy)]
pub(in crate::cli) enum Scope {
    /// Every provider.
    Every,
    /// Those the `--workflow` files call for.
    Workflows,
}

impl Scope {
    const fn all_held(self) -> &'static str {
        match self {
            Self::Every => "✓ You already hold a credential of each provider.",
            Self::Workflows => {
                "✓ The providers these workflows call for are covered by credentials you hold or credentials available on the runner."
            }
        }
    }

    const fn again(self) -> &'static str {
        match self {
            Self::Every => "useful account credential connect --all",
            Self::Workflows => "useful account credential connect --workflow FILE",
        }
    }
}

/// What the member can do to connect a coding agent after a failed attempt.
fn native_remedy(provider: &str) -> Option<&'static str> {
    match provider {
        "codex" => Some(
            "When codex is not on your PATH, install Codex so that it is, or import an auth.json:\n  useful account credential connect codex --runner RUNNER --from-file PATH",
        ),
        _ => None,
    }
}

/// Prints one outcome per provider `useful account credential connect` signed in to or passed
/// over, after their own output, as the last JSON event or a report on standard output; `code` is
/// the command's exit status. The report's verdict claims each grant made only when every provider
/// ended with one, and its remedies name what each other outcome present leaves to do: `useful
/// account credential reconnect CREDENTIAL` for each grant of `reconnect`, the grants of the
/// providers passed over as `needs_attention`.
pub(super) fn write_create_summary(
    deployment: &str,
    outcomes: &[(&str, &'static str)],
    reconnect_grants: &[&str],
    code: ExitCode,
    scope: Scope,
    json: bool,
) -> anyhow::Result<()> {
    let outcome = match code {
        _ if outcomes.is_empty() => "nothing_to_create",
        ExitCode::Success => "completed",
        ExitCode::Interrupted => "interrupted",
        ExitCode::Terminated => "terminated",
        _ => "failed",
    };
    if json {
        return write_json_line(&CreateSummary {
            providers: outcomes
                .iter()
                .map(|&(provider, outcome)| CreateOutcome { provider, outcome })
                .collect(),
            ..CreateSummary::new(deployment, outcome)
        });
    }
    let mut stdout = io::stdout().lock();
    if outcome == "nothing_to_create" {
        writeln!(stdout, "{}", scope.all_held())?;
        writeln!(stdout, "deployment: {deployment}")?;
        return stdout.flush().map_err(Into::into);
    }
    let with = |wanted: &str| -> Vec<&str> {
        outcomes
            .iter()
            .filter(|(_, outcome)| *outcome == wanted)
            .map(|(provider, _)| *provider)
            .collect()
    };
    let started = with("started");
    let unavailable = with("provider_unavailable");
    let runner_required = with(RUNNER_REQUIRED);
    let reconnect = with(NEEDS_ATTENTION);
    let failed = with("failed");
    let made = |kinds: &[&str]| outcomes.iter().all(|(_, outcome)| kinds.contains(outcome));
    let verdict = match outcome {
        "completed" if made(&["created"]) => "✓ Signed in to each provider you lacked.",
        "completed" => "! Not every provider you lacked has a credential yet.",
        "interrupted" | "terminated" => "✗ Stopped before each sign-in ended.",
        _ if failed.is_empty() => "✗ No credential made: each provider was passed over.",
        _ => "✗ Not every sign-in ended with a credential.",
    };
    writeln!(stdout, "\n{verdict}")?;
    for (provider, outcome) in outcomes {
        writeln!(stdout, "{provider}: {outcome}")?;
    }
    writeln!(stdout, "deployment: {deployment}")?;
    if !started.is_empty() {
        writeln!(
            stdout,
            "\nStarted, not yet approved: {}. Approve each at the URL printed for it to make its credential, then see your credentials:\n  useful account credential list",
            started.join(", ")
        )?;
    }
    if !unavailable.is_empty() {
        writeln!(
            stdout,
            "\nThis deployment does not serve credentials of {}. Ask the deployment operator which providers it serves credentials for.",
            unavailable.join(", ")
        )?;
    }
    for provider in runner_required {
        let connect = if provider == "codex" {
            super::create::CONNECT_CODEX
        } else {
            super::sign_in::CONNECT
        };
        writeln!(stdout, "\nName the runner for {provider}:\n  {connect}")?;
    }
    if !reconnect.is_empty() {
        writeln!(
            stdout,
            "\nYour credentials of {} need reconnecting, which this command does not do. Sign in to each again:",
            reconnect.join(", ")
        )?;
        for grant in reconnect_grants {
            writeln!(stdout, "  useful account credential reconnect {grant}")?;
        }
    }
    for remedy in failed.iter().filter_map(|provider| native_remedy(provider)) {
        writeln!(stdout, "\n{remedy}")?;
    }
    match outcome {
        "failed" if !failed.is_empty() => writeln!(
            stdout,
            "\nFix what each failed sign-in reported, then run the command again to sign in to each provider you still lack:\n  {}",
            scope.again()
        )?,
        "interrupted" | "terminated" => writeln!(
            stdout,
            "\nRun the command again to sign in to each provider you still lack:\n  {}",
            scope.again()
        )?,
        _ => {}
    }
    stdout.flush()?;
    Ok(())
}

/// Reports a failure that ended `useful account credential connect` without a provider before any
/// sign-in: as its summary event, or on standard error with its remedy.
pub(super) fn write_create_refusal(
    deployment: &str,
    report: &ApiFailureReport,
    json: bool,
) -> anyhow::Result<ExitCode> {
    if json {
        write_json_line(&CreateSummary {
            category: report.category,
            retry_after: report.retry_after,
            ..CreateSummary::new(deployment, report.outcome)
        })?;
    } else {
        let mut stderr = io::stderr().lock();
        writeln!(stderr, "{}\n\n{}", report.summary, report.remedy)?;
    }
    Ok(report.class.exit_code())
}

fn write_json(value: &impl Serialize) -> anyhow::Result<()> {
    super::super::super::write_pretty_json(value).context("write JSON credential result")
}

fn write_json_line(value: &impl Serialize) -> anyhow::Result<()> {
    super::super::super::write_json_line(value).context("write JSON credential event")
}
