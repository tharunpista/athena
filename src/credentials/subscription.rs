//! CLI subscriptions inside the one encrypted vault map. One entry per account,
//! `sub-meta:<provider>/<account>`, holds the secret-free `SubscriptionEntitlement` JSON; the name
//! holds `:`, so the API-key code never reads it. There is no secret to store. Connecting also
//! selects the account (`sel:<provider>`), which makes API-key lookup for the provider find
//! nothing rather than fall back to another account. Every change is one locked, verified write.

use zeroize::Zeroizing;

use super::accounts::{clear_selection, mutate, select_key, selected_account};
use super::load_all;
use super::Store;
use crate::auth::subscription::SubscriptionEntitlement;
use crate::auth::{AccountId, AuthError, AuthProviderId, AuthStatus};
use crate::config::AppPaths;
use crate::error::AppError;

const META_PREFIX: &str = "sub-meta:";

fn entry(provider: &AuthProviderId, account: &AccountId) -> String {
    format!("{META_PREFIX}{provider}/{account}")
}

fn parse(json: &str) -> Result<SubscriptionEntitlement, AuthError> {
    serde_json::from_str(json).map_err(|_| AuthError::CorruptMetadata)
}

/// Stores the record (replacing an earlier one, which a fresh connect supersedes) and selects the
/// account for the provider.
pub fn save_entitlement(
    paths: &AppPaths,
    (provider, account): (&AuthProviderId, &AccountId),
    entitlement: &SubscriptionEntitlement,
) -> Result<(), AppError> {
    let json = serde_json::to_string(entitlement).map_err(|_| AuthError::CorruptMetadata)?;
    mutate(paths, |map| {
        map.insert(entry(provider, account), Zeroizing::new(json));
        map.insert(select_key(provider), Zeroizing::new(account.to_string()));
        Ok(())
    })
}

/// The provider's selected account and its record, when the selected account is a subscription.
pub fn selected(
    paths: &AppPaths,
    provider: &AuthProviderId,
) -> Result<Option<(AccountId, SubscriptionEntitlement)>, AppError> {
    Ok(selected_in(&load_all(paths)?, provider)?)
}

/// As `selected`, over a vault map already read.
pub fn selected_in(
    map: &Store,
    provider: &AuthProviderId,
) -> Result<Option<(AccountId, SubscriptionEntitlement)>, AuthError> {
    let account = selected_account(map, provider);
    let found = map
        .get(&entry(provider, &account))
        .map(|json| parse(json))
        .transpose()?;
    Ok(found.map(|ent| (account, ent)))
}

/// Every stored subscription, ordered by provider then account. Entries that do not parse are
/// skipped.
pub fn list_entitlements(
    paths: &AppPaths,
) -> Result<Vec<(AuthProviderId, AccountId, SubscriptionEntitlement)>, AppError> {
    let map = load_all(paths)?;
    Ok(map
        .iter()
        .filter_map(|(key, json)| {
            let (p, a) = key.strip_prefix(META_PREFIX)?.split_once('/')?;
            Some((
                AuthProviderId::new(p).ok()?,
                AccountId::new(a).ok()?,
                parse(json).ok()?,
            ))
        })
        .collect())
}

fn revoke_in(
    map: &mut Store,
    provider: &AuthProviderId,
    account: &AccountId,
) -> Result<(), AuthError> {
    let key = entry(provider, account);
    let mut record = parse(map.get(&key).ok_or(AuthError::AccountNotFound)?)?;
    record.status = AuthStatus::Revoked;
    let json = serde_json::to_string(&record).map_err(|_| AuthError::CorruptMetadata)?;
    map.insert(key, Zeroizing::new(json));
    Ok(())
}

/// Persists `Revoked`; the account stays selected, so it is refused, not replaced by a fallback.
pub fn revoke_entitlement(
    paths: &AppPaths,
    provider: &AuthProviderId,
    account: &AccountId,
) -> Result<(), AppError> {
    mutate(paths, |map| revoke_in(map, provider, account))
}

/// Deletes the record, and the selection when it pointed at this account.
pub fn remove_entitlement(
    paths: &AppPaths,
    provider: &AuthProviderId,
    account: &AccountId,
) -> Result<(), AppError> {
    mutate(paths, |map| {
        map.remove(&entry(provider, account))
            .ok_or(AuthError::AccountNotFound)?;
        if selected_account(map, provider) == *account {
            clear_selection(map, provider.as_str());
        }
        Ok(())
    })
}
