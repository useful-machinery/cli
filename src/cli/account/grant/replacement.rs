//! The grants of a provider the member already holds, which `useful account credential connect`
//! never replaces: `create PROVIDER` refuses to start a sign-in while one is held, naming `useful
//! account credential reconnect` for each, and `create --workflow` passes over a provider whose
//! every held grant needs reconnecting.

use anyhow::anyhow;

use crate::cli::CommandFailure;
use crate::exit_code::ExitCode;
use useful_api::{
    CredentialReason, MEMBER_GRANT_PAGE, MemberGrant, MemberGrantApi, MemberGrantFailure,
    MemberGrantKind, MemberGrantState,
};
use useful_support::RunnerCredentialState;

use super::projection;

/// The member's grants of the provider `provider` names, of `kind`, that keep `create` from a new
/// sign-in: those that are `active` or `needs_attention` at the OAuth provider's row, or for a
/// native provider in the named organization if any. A revoked grant is not held.
pub(super) fn held(
    api: &MemberGrantApi,
    provider: &str,
    kind: MemberGrantKind,
    organization_id: Option<&str>,
) -> Result<Vec<MemberGrant>, MemberGrantFailure> {
    let invalid = MemberGrantFailure::InvalidResponse {
        credential_rejected: false,
    };
    let grants = super::super::super::paging::every_page(invalid, |cursor| {
        api.list(Some(kind), Some(MEMBER_GRANT_PAGE), cursor)
            .map(|page| (page.items, page.next_cursor))
    })?;
    Ok(grants
        .into_iter()
        .filter(|grant| holds(grant, provider, organization_id))
        .collect())
}

/// The member's unrevoked native logins on the selected runner.
pub(super) fn held_on_runner(
    api: &MemberGrantApi,
    provider: &str,
    runner: &str,
) -> Result<Vec<MemberGrant>, MemberGrantFailure> {
    let mut grants = held(
        api,
        provider,
        MemberGrantKind::ProviderCredentialKindNative,
        None,
    )?;
    grants.retain(|grant| grant.runner_id.as_deref() == Some(runner));
    Ok(grants)
}

/// Whether `grant` is held for the provider `provider` names. An OAuth grant belongs to exactly
/// one row. A native grant is narrowed by organization only when `organization_id` is given.
pub(super) fn holds(grant: &MemberGrant, provider: &str, organization_id: Option<&str>) -> bool {
    let matches_organization = if grant.kind == MemberGrantKind::ProviderCredentialKindOAuth {
        grant.organization_id.as_deref() == organization_id
    } else {
        organization_id.is_none_or(|id| grant.organization_id.as_deref() == Some(id))
    };
    grant.provider == provider
        && matches_organization
        && matches!(
            grant.state,
            MemberGrantState::CredentialStateActive
                | MemberGrantState::CredentialStateNeedsAttention
        )
}

/// Whether the grant needs reconnecting. An exhausted login remains held while it waits for
/// its limit to reset. A refusal on the bound runner can still require reconnecting.
pub(super) fn needs_reconnecting(grant: &MemberGrant) -> bool {
    (grant.state == MemberGrantState::CredentialStateNeedsAttention
        && grant.reason != Some(CredentialReason::CredentialReasonExhausted))
        || projection::grant_status(grant, projection::grant_binding(grant).as_ref()).runner_state
            == RunnerCredentialState::Refused
}

/// Refuses `useful account credential connect PROVIDER` when the member already holds grants
/// `held` of the provider `provider` names: `create` never replaces. Exit 2, naming each held grant
/// with the `useful account credential reconnect` that signs in to it again; nothing held lets the
/// command go on.
pub(super) fn refuse_held(provider: &str, held: &[MemberGrant]) -> Result<(), CommandFailure> {
    let Some(first) = held.first() else {
        return Ok(());
    };
    let ids = held
        .iter()
        .map(|grant| grant.id.as_str())
        .collect::<Vec<_>>()
        .join(", ");
    let what_stays = match first.kind {
        MemberGrantKind::ProviderCredentialKindNative => "its ID and runner",
        MemberGrantKind::ProviderCredentialKindOAuth => "its ID",
    };
    let (diagnostic, when) = if held.len() == 1 {
        (
            format!("you already hold a {provider} credential: {}", first.id),
            "to it again",
        )
    } else {
        (
            format!(
                "you already hold {} {provider} credentials: {ids}",
                held.len()
            ),
            "to one of them again",
        )
    };
    let commands = held
        .iter()
        .map(|grant| format!("\n  useful account credential reconnect {}", grant.id))
        .collect::<String>();
    Err(CommandFailure::with_exit_code(
        anyhow!("{diagnostic}\n\nSign in {when}, which keeps {what_stays}:{commands}"),
        ExitCode::UsageError,
    ))
}
