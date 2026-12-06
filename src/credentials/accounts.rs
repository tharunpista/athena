//! Multi-account API keys inside the one encrypted vault map. The default account keeps its
//! legacy entry (`<provider>`); other accounts live at `<provider>/<account>`. Metadata is a JSON
//! `TokenMetadata` at `meta:<provider>/<account>` and the selection at `sel:<provider>`. Provider
//! ids cannot hold `/` or `:`, so no entry can collide with a legacy one. Every change is one
//! locked read-modify-write through the vault's verified atomic file replace.

use std::collections::BTreeSet;
use std::time::{SystemTime, UNIX_EPOCH};

use zeroize::Zeroizing;

use super::{app_error, load_all, migrate, read_vault, with_kek, write_vault, Store};
use crate::auth::{
    validate_api_key, AccountId, AuthError, AuthProviderId, AuthStatus, AuthType, CredentialRef,
    TokenMetadata, UNKEYED_FINGERPRINT,
};
use crate::config::{AppPaths, SecretString};
use crate::error::AppError;
use crate::scanner::FingerprintKey;
use crate::vault::{self, Lock};

const META_PREFIX: &str = "meta:";
const SELECT_PREFIX: &str = "sel:";
/// Ten years; a later `expires_at` is refused.
pub(super) const MAX_EXPIRY_AHEAD_SECS: u64 = 10 * 365 * 24 * 3600;
pub(super) const EXPIRY_TOO_FAR: &str = "expiry is too far in the future";

/// One listed account: safe handle, lifecycle record, status now, and whether it is selected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountSummary {
    pub cred_ref: CredentialRef,
    pub metadata: TokenMetadata,
    pub status: AuthStatus,
    pub selected: bool,
}

/// Seconds since the epoch. An unreadable clock is an error: a fallback of 0 would make every
/// expiry look like it is still in the future.
pub fn unix_now() -> Result<u64, AuthError> {
    secs_since_epoch(SystemTime::now())
}

pub(super) fn secs_since_epoch(time: SystemTime) -> Result<u64, AuthError> {
    time.duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| AuthError::ClockUnavailable)
}

/// True for every entry that is not a legacy `<provider>` key.
pub(super) fn is_account_entry(name: &str) -> bool {
    name.contains(['/', ':'])
}

fn secret_key(provider: &AuthProviderId, account: &AccountId) -> String {
    if *account == AccountId::default() {
        provider.to_string()
    } else {
        format!("{provider}/{account}")
    }
}

fn meta_key(provider: &AuthProviderId, account: &AccountId) -> String {
    format!("{META_PREFIX}{provider}/{account}")
}

pub(super) fn select_key(provider: &AuthProviderId) -> String {
    format!("{SELECT_PREFIX}{provider}")
}

pub(super) fn forget_metadata(map: &mut Store, provider: &str, account: &AccountId) {
    map.remove(&format!("{META_PREFIX}{provider}/{account}"));
}

pub(super) fn clear_selection(map: &mut Store, provider: &str) {
    map.remove(&format!("{SELECT_PREFIX}{provider}"));
}

pub(super) fn selected_account(map: &Store, provider: &AuthProviderId) -> AccountId {
    map.get(&select_key(provider))
        .and_then(|name| AccountId::new(name).ok())
        .unwrap_or_default()
}

/// Stored metadata, or a record synthesised for a legacy key that has none (times unknown). A
/// stored record that cannot be parsed is `CorruptMetadata`, never replaced by a fresh one. The
/// fingerprint is recomputed when a key is available: the first key of a new vault is stored
/// while the process still has only the unkeyed fallback.
fn metadata_of(
    map: &Store,
    fp: &FingerprintKey,
    provider: &AuthProviderId,
    account: &AccountId,
) -> Result<Option<TokenMetadata>, AuthError> {
    let Some(secret) = map.get(&secret_key(provider, account)) else {
        return Ok(None);
    };
    let stored: Option<TokenMetadata> = map
        .get(&meta_key(provider, account))
        .map(|json| serde_json::from_str(json).map_err(|_| AuthError::CorruptMetadata))
        .transpose()?;
    let live = fp.display(secret);
    let mut metadata = stored.unwrap_or_else(|| TokenMetadata {
        fingerprint: live.clone(),
        created_at: 0,
        rotated_at: None,
        expires_at: None,
        revoked: false,
    });
    if live != UNKEYED_FINGERPRINT {
        metadata.fingerprint = live;
    }
    Ok(Some(metadata))
}

fn put_metadata(
    map: &mut Store,
    provider: &AuthProviderId,
    account: &AccountId,
    m: &TokenMetadata,
) {
    // Plain strings and integers always serialise.
    let json = serde_json::to_string(m).unwrap_or_default();
    map.insert(meta_key(provider, account), Zeroizing::new(json));
}

/// The accounts stored for `provider`, default first.
fn accounts_of(map: &Store, provider: &AuthProviderId) -> Vec<AccountId> {
    let prefix = format!("{provider}/");
    let named = map
        .keys()
        .filter_map(|k| k.strip_prefix(&prefix))
        .filter_map(|name| AccountId::new(name).ok());
    let default = map.contains_key(provider.as_str()).then(AccountId::default);
    default.into_iter().chain(named).collect()
}

/// Rejects a past expiry and one beyond `MAX_EXPIRY_AHEAD_SECS`. Expiry is wall-clock time (a
/// monotonic clock does not survive a restart), so a clock set back revives an expired key; the
/// bound only limits typos and absurd values.
fn check_expiry(expires_at: Option<u64>, now: u64) -> Result<(), AppError> {
    match expires_at {
        Some(t) if t <= now => Err(AuthError::Expired.into()),
        Some(t) if t > now.saturating_add(MAX_EXPIRY_AHEAD_SECS) => {
            Err(AppError::Usage(EXPIRY_TOO_FAR.to_owned()))
        }
        _ => Ok(()),
    }
}

/// The account that already holds `key` for `provider`, as a duplicate error.
fn check_duplicate(
    map: &Store,
    fp: &FingerprintKey,
    provider: &AuthProviderId,
    key: &str,
) -> Result<(), AuthError> {
    for account in accounts_of(map, provider) {
        let stored = &map[&secret_key(provider, &account)];
        if vault::same_secret(stored, key) {
            return Err(AuthError::DuplicateCredential {
                account,
                fingerprint: fp.display(key),
            });
        }
    }
    Ok(())
}

/// Runs `change` on the vault map under the cross-process lock and stores the result atomically.
/// A change that errors stores nothing.
pub(super) fn mutate<T>(
    paths: &AppPaths,
    change: impl FnOnce(&mut Store) -> Result<T, AuthError>,
) -> Result<T, AppError> {
    let home = &paths.athena_home;
    let stored = with_kek(|kek| {
        let _lock = Lock::acquire(home)?;
        migrate(home, kek)?;
        let mut map = read_vault(home, kek)?;
        match change(&mut map) {
            Ok(value) => write_vault(home, kek, &map).map(|()| Ok(value)),
            Err(err) => Ok(Err(err)),
        }
    })
    .map_err(app_error)?;
    Ok(stored?)
}

/// Adds a new account holding `key`. Rejects a malformed key, a taken account, a key already
/// registered for this provider (under any account) and an `expires_at` that has passed.
pub fn register_account(
    paths: &AppPaths,
    fp: &FingerprintKey,
    provider: &AuthProviderId,
    account: &AccountId,
    key: &SecretString,
    expires_at: Option<u64>,
    now: u64,
) -> Result<TokenMetadata, AppError> {
    validate_api_key(key.expose())?;
    check_expiry(expires_at, now)?;
    mutate(paths, |map| {
        if map.contains_key(&secret_key(provider, account)) {
            return Err(AuthError::AccountExists);
        }
        check_duplicate(map, fp, provider, key.expose())?;
        let metadata = TokenMetadata {
            fingerprint: fp.display(key.expose()),
            created_at: now,
            rotated_at: None,
            expires_at,
            revoked: false,
        };
        map.insert(
            secret_key(provider, account),
            Zeroizing::new(key.expose().to_owned()),
        );
        put_metadata(map, provider, account, &metadata);
        Ok(metadata)
    })
}

/// Atomically replaces the account's secret: the old key stops resolving, the new one is active
/// (any revocation is cleared), and the rotated time and fingerprint are recorded. The key must
/// differ from every key registered for the provider.
pub fn rotate_api_key(
    paths: &AppPaths,
    fp: &FingerprintKey,
    provider: &AuthProviderId,
    account: &AccountId,
    new_key: &SecretString,
    expires_at: Option<u64>,
    now: u64,
) -> Result<TokenMetadata, AppError> {
    validate_api_key(new_key.expose())?;
    check_expiry(expires_at, now)?;
    mutate(paths, |map| {
        let old = metadata_of(map, fp, provider, account)?.ok_or(AuthError::AccountNotFound)?;
        check_duplicate(map, fp, provider, new_key.expose())?;
        let metadata = TokenMetadata {
            fingerprint: fp.display(new_key.expose()),
            rotated_at: Some(now),
            expires_at,
            revoked: false,
            ..old
        };
        map.insert(
            secret_key(provider, account),
            Zeroizing::new(new_key.expose().to_owned()),
        );
        put_metadata(map, provider, account, &metadata);
        Ok(metadata)
    })
}

/// Persists revocation: the account stays refused, across restarts, until its key is replaced
/// (`rotate_api_key`, a default-account login) or the account is deleted.
pub fn revoke_credential(
    paths: &AppPaths,
    fp: &FingerprintKey,
    provider: &AuthProviderId,
    account: &AccountId,
) -> Result<(), AppError> {
    mutate(paths, |map| {
        let mut metadata =
            metadata_of(map, fp, provider, account)?.ok_or(AuthError::AccountNotFound)?;
        metadata.revoked = true;
        put_metadata(map, provider, account, &metadata);
        Ok(())
    })
}

/// Sets or clears the account's expiry; a time that has already passed is rejected.
pub fn update_expiry(
    paths: &AppPaths,
    fp: &FingerprintKey,
    provider: &AuthProviderId,
    account: &AccountId,
    expires_at: Option<u64>,
    now: u64,
) -> Result<TokenMetadata, AppError> {
    check_expiry(expires_at, now)?;
    mutate(paths, |map| {
        let mut metadata =
            metadata_of(map, fp, provider, account)?.ok_or(AuthError::AccountNotFound)?;
        metadata.expires_at = expires_at;
        put_metadata(map, provider, account, &metadata);
        Ok(metadata)
    })
}

/// Makes `account` the one that `load_credential_for` resolves for `provider`.
pub fn select_account(
    paths: &AppPaths,
    provider: &AuthProviderId,
    account: &AccountId,
) -> Result<(), AppError> {
    mutate(paths, |map| {
        if !map.contains_key(&secret_key(provider, account)) {
            return Err(AuthError::AccountNotFound);
        }
        map.insert(select_key(provider), Zeroizing::new(account.to_string()));
        Ok(())
    })
}

/// Removes the account's key and metadata; deleting the selected account clears the selection.
pub fn delete_account(
    paths: &AppPaths,
    provider: &AuthProviderId,
    account: &AccountId,
) -> Result<(), AppError> {
    mutate(paths, |map| {
        map.remove(&secret_key(provider, account))
            .ok_or(AuthError::AccountNotFound)?;
        forget_metadata(map, provider.as_str(), account);
        if selected_account(map, provider) == *account {
            clear_selection(map, provider.as_str());
        }
        Ok(())
    })
}

/// The key stored for `account` even when it is revoked or expired: callers need it to name what
/// the account held (its cache entries) before the account changes.
pub fn account_secret(
    paths: &AppPaths,
    provider: &AuthProviderId,
    account: &AccountId,
) -> Result<Option<SecretString>, AppError> {
    let map = load_all(paths)?;
    let secret = map.get(&secret_key(provider, account));
    Ok(secret.map(|s| SecretString::new(String::clone(s))))
}

/// Every account stored for `provider`, default first, then by name.
pub fn list_accounts(
    paths: &AppPaths,
    fp: &FingerprintKey,
    provider: &AuthProviderId,
    now: u64,
) -> Result<Vec<AccountSummary>, AppError> {
    let map = load_all(paths)?;
    let selected = selected_account(&map, provider);
    let mut summaries = Vec::new();
    for account in accounts_of(&map, provider) {
        let Some(metadata) = metadata_of(&map, fp, provider, &account)? else {
            continue;
        };
        summaries.push(AccountSummary {
            cred_ref: CredentialRef::new(
                provider.clone(),
                account.clone(),
                AuthType::ApiKey,
                &metadata.fingerprint,
            ),
            status: metadata.status(now),
            selected: account == selected,
            metadata,
        });
    }
    Ok(summaries)
}

/// The selected account's key (the default account unless another was selected). A revoked or
/// expired key is an error, not an absent one.
pub(super) fn resolve_selected(
    map: &Store,
    provider: &AuthProviderId,
    now: u64,
) -> Result<Option<SecretString>, AuthError> {
    let account = selected_account(map, provider);
    let Some(secret) = map.get(&secret_key(provider, &account)) else {
        return Ok(None);
    };
    check_usable(map, &meta_key(provider, &account), now)?;
    Ok(Some(SecretString::new(String::clone(secret))))
}

/// The selected account's key standing without reading the key: `None` when there is none, `Ok`
/// when it is usable, the revoked, expired or corrupt error otherwise.
pub(super) fn key_status(
    map: &Store,
    provider: &AuthProviderId,
    now: u64,
) -> Option<Result<(), AuthError>> {
    let account = selected_account(map, provider);
    map.contains_key(&secret_key(provider, &account))
        .then(|| check_usable(map, &meta_key(provider, &account), now))
}

/// Every provider name the vault mentions, by its selection entry or its default-account entry.
fn provider_names(map: &Store) -> BTreeSet<&str> {
    map.keys()
        .filter_map(|name| {
            name.strip_prefix(SELECT_PREFIX)
                .or_else(|| (!is_account_entry(name)).then_some(name.as_str()))
        })
        .collect()
}

/// The usable key per provider, as `resolve_selected` answers for it; see `load_credentials`.
#[cfg(test)]
pub(super) fn effective_keys(map: &Store, now: u64) -> Store {
    provider_names(map)
        .into_iter()
        .filter_map(|name| {
            let id = AuthProviderId::new(name).ok()?;
            let key = resolve_selected(map, &id, now).ok()??;
            Some((name.to_owned(), Zeroizing::new(key.expose().to_owned())))
        })
        .collect()
}

/// The providers whose selected account holds a usable key at `now`. Metadata only: no key value
/// is copied, so a menu can list connections without holding any secret.
pub(super) fn key_providers(map: &Store, now: u64) -> BTreeSet<String> {
    provider_names(map)
        .into_iter()
        .filter(|name| {
            AuthProviderId::new(name)
                .ok()
                .and_then(|id| key_status(map, &id, now))
                .is_some_and(|status| status.is_ok())
        })
        .map(str::to_owned)
        .collect()
}

/// Refuses an account whose metadata record says revoked or expired, or cannot be parsed.
fn check_usable(map: &Store, meta_entry: &str, now: u64) -> Result<(), AuthError> {
    let Some(json) = map.get(meta_entry) else {
        return Ok(());
    };
    let metadata: TokenMetadata =
        serde_json::from_str(json).map_err(|_| AuthError::CorruptMetadata)?;
    match metadata.status(now) {
        AuthStatus::Revoked => Err(AuthError::Revoked),
        AuthStatus::Expired => Err(AuthError::Expired),
        _ => Ok(()),
    }
}

/// True when `provider`'s default-account metadata says revoked.
pub(super) fn default_key_revoked(map: &Store, provider: &str) -> bool {
    map.get(&format!("{META_PREFIX}{provider}/{}", AccountId::default()))
        .and_then(|json| serde_json::from_str::<TokenMetadata>(json).ok())
        .is_some_and(|m| m.revoked)
}
