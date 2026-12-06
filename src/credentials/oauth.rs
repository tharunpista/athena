//! OAuth sessions inside the one encrypted vault map. Per account three entries, none of which
//! the API-key code reads (their names hold `:`): `oauth-at:<provider>/<account>` and
//! `oauth-rt:<provider>/<account>` are the raw tokens, `oauth-meta:<provider>/<account>` is the
//! secret-free `OAuthRecord` JSON. Tokens are plain vault strings so no secret is ever serialised
//! by a type of ours. Every change is one locked, verified, atomic write (`mutate`).

use std::fmt;

use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use super::accounts::{mutate, selected_account};
use super::load_all;
use super::Store;
use crate::auth::oauth::TokenSet;
use crate::auth::{AccountId, AuthError, AuthProviderId, TokenMetadata};
use crate::config::AppPaths;
use crate::error::AppError;

const ACCESS_PREFIX: &str = "oauth-at:";
const REFRESH_PREFIX: &str = "oauth-rt:";
const META_PREFIX: &str = "oauth-meta:";

/// Everything about a session except its tokens; the endpoints are kept so a refresh or a
/// revocation needs only the account (and are checked against the URL policy again on every use).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OAuthRecord {
    pub metadata: TokenMetadata,
    pub scopes: Vec<String>,
    pub client_id: String,
    pub token_endpoint: String,
    pub revocation_endpoint: Option<String>,
}

/// A stored session. Tokens are `None` once the session is revoked.
pub struct StoredSession {
    pub record: OAuthRecord,
    pub access_token: Option<Zeroizing<String>>,
    pub refresh_token: Option<Zeroizing<String>>,
}

impl fmt::Debug for StoredSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("StoredSession([REDACTED])")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SaveMode {
    /// A first login: the account must not exist.
    New,
    /// A new grant for an existing account, revoked or not.
    Reauthorize,
    /// A refresh: the account must exist and must not have been revoked meanwhile.
    Refresh,
}

fn entry(prefix: &str, provider: &AuthProviderId, account: &AccountId) -> String {
    format!("{prefix}{provider}/{account}")
}

fn record_of(map: &Store, key: &str) -> Result<Option<OAuthRecord>, AuthError> {
    map.get(key)
        .map(|json| serde_json::from_str(json).map_err(|_| AuthError::CorruptMetadata))
        .transpose()
}

fn secret(map: &Store, key: &str) -> Option<Zeroizing<String>> {
    map.get(key).map(|v| Zeroizing::new(String::clone(v)))
}

pub fn load_session(
    paths: &AppPaths,
    provider: &AuthProviderId,
    account: &AccountId,
) -> Result<Option<StoredSession>, AppError> {
    let map = load_all(paths)?;
    let Some(record) = record_of(&map, &entry(META_PREFIX, provider, account))? else {
        return Ok(None);
    };
    Ok(Some(StoredSession {
        record,
        access_token: secret(&map, &entry(ACCESS_PREFIX, provider, account)),
        refresh_token: secret(&map, &entry(REFRESH_PREFIX, provider, account)),
    }))
}

/// Stores `tokens` and `record` together. A refresh that returned no new refresh token keeps the
/// stored one (RFC 6749 section 6); a new login or reauthorization drops it.
pub fn save_session(
    paths: &AppPaths,
    ids: (&AuthProviderId, &AccountId),
    tokens: &TokenSet,
    record: &OAuthRecord,
    mode: SaveMode,
) -> Result<(), AppError> {
    let json = serde_json::to_string(record).map_err(|_| AuthError::CorruptMetadata)?;
    mutate(paths, |map| write_session(map, ids, tokens, json, mode))
}

fn write_session(
    map: &mut Store,
    (provider, account): (&AuthProviderId, &AccountId),
    tokens: &TokenSet,
    json: String,
    mode: SaveMode,
) -> Result<(), AuthError> {
    let meta_key = entry(META_PREFIX, provider, account);
    let existing = record_of(map, &meta_key)?;
    match (mode, &existing) {
        (SaveMode::New, Some(_)) => return Err(AuthError::AccountExists),
        (SaveMode::Reauthorize | SaveMode::Refresh, None) => {
            return Err(AuthError::AccountNotFound)
        }
        (SaveMode::Refresh, Some(old)) if old.metadata.revoked => return Err(AuthError::Revoked),
        _ => {}
    }
    let (at_key, rt_key) = (
        entry(ACCESS_PREFIX, provider, account),
        entry(REFRESH_PREFIX, provider, account),
    );
    let kept = (mode == SaveMode::Refresh && tokens.refresh_token.is_none())
        .then(|| secret(map, &rt_key))
        .flatten();
    map.remove(&rt_key);
    if let Some(rt) = tokens.refresh_token.clone().or(kept) {
        map.insert(rt_key, rt);
    }
    map.insert(at_key, tokens.access_token.clone());
    map.insert(meta_key, Zeroizing::new(json));
    Ok(())
}

fn is_sent(stored: Option<&Zeroizing<String>>, sent: &str) -> bool {
    stored.is_some_and(|t| bool::from(t.as_bytes().ct_eq(sent.as_bytes())))
}

/// Compare-and-set for a refresh: stores `tokens` only while the stored refresh token is still
/// `sent`, the one the exchange was made with, checked under the vault lock together with the
/// write (the lock is never held across the network call). When another process rotated it
/// meanwhile nothing is written and the stored session is returned instead.
pub fn save_refreshed(
    paths: &AppPaths,
    ids: (&AuthProviderId, &AccountId),
    sent: &str,
    (tokens, record): (&TokenSet, &OAuthRecord),
) -> Result<Option<StoredSession>, AppError> {
    let json = serde_json::to_string(record).map_err(|_| AuthError::CorruptMetadata)?;
    mutate(paths, |map| {
        let stored = session_in(map, ids)?;
        if !is_sent(stored.refresh_token.as_ref(), sent) {
            return Ok(Some(stored));
        }
        write_session(map, ids, tokens, json, SaveMode::Refresh).map(|()| None)
    })
}

fn session_in(
    map: &Store,
    (provider, account): (&AuthProviderId, &AccountId),
) -> Result<StoredSession, AuthError> {
    let record = record_of(map, &entry(META_PREFIX, provider, account))?
        .ok_or(AuthError::AccountNotFound)?;
    Ok(StoredSession {
        record,
        access_token: secret(map, &entry(ACCESS_PREFIX, provider, account)),
        refresh_token: secret(map, &entry(REFRESH_PREFIX, provider, account)),
    })
}

/// The account whose session the runtime uses for `provider`: the selected account (the default
/// one unless another was selected, as for API keys), when it holds a session.
pub fn selected_session(
    paths: &AppPaths,
    provider: &AuthProviderId,
) -> Result<Option<AccountId>, AppError> {
    let map = load_all(paths)?;
    let account = selected_account(&map, provider);
    Ok(map
        .contains_key(&entry(META_PREFIX, provider, &account))
        .then_some(account))
}

/// The selected account's session in a vault map already read, when it holds one.
pub fn selected_in(
    map: &Store,
    provider: &AuthProviderId,
) -> Result<Option<StoredSession>, AuthError> {
    let account = selected_account(map, provider);
    if !map.contains_key(&entry(META_PREFIX, provider, &account)) {
        return Ok(None);
    }
    session_in(map, (provider, &account)).map(Some)
}

fn revoke_in(
    map: &mut Store,
    provider: &AuthProviderId,
    account: &AccountId,
) -> Result<(), AuthError> {
    let meta_key = entry(META_PREFIX, provider, account);
    let mut record = record_of(map, &meta_key)?.ok_or(AuthError::AccountNotFound)?;
    record.metadata.revoked = true;
    map.remove(&entry(ACCESS_PREFIX, provider, account));
    map.remove(&entry(REFRESH_PREFIX, provider, account));
    let json = serde_json::to_string(&record).map_err(|_| AuthError::CorruptMetadata)?;
    map.insert(meta_key, Zeroizing::new(json));
    Ok(())
}

/// Wipes both tokens and persists `revoked`. Idempotent.
pub fn revoke_session(
    paths: &AppPaths,
    provider: &AuthProviderId,
    account: &AccountId,
) -> Result<(), AppError> {
    mutate(paths, |map| revoke_in(map, provider, account))
}

/// Revokes the session only when the stored refresh token is still `sent`, the one a refused
/// refresh was made with. Under the vault lock, so a process that rotated the token meanwhile is
/// not wiped: then nothing changes and the stored session is returned instead.
pub fn revoke_unless_rotated(
    paths: &AppPaths,
    (provider, account): (&AuthProviderId, &AccountId),
    sent: &str,
) -> Result<Option<StoredSession>, AppError> {
    mutate(paths, |map| {
        let stored = session_in(map, (provider, account))?;
        if is_sent(stored.refresh_token.as_ref(), sent) {
            return revoke_in(map, provider, account).map(|()| None);
        }
        Ok(Some(stored))
    })
}

/// One stored session as `oauth list` shows it: no token, only whether a refresh token exists.
pub struct SessionSummary {
    pub provider: AuthProviderId,
    pub account: AccountId,
    pub record: OAuthRecord,
    pub has_refresh_token: bool,
}

/// Every stored session, ordered by provider then account. Entries that do not parse are skipped.
pub fn list_sessions(paths: &AppPaths) -> Result<Vec<SessionSummary>, AppError> {
    let map = load_all(paths)?;
    Ok(map
        .keys()
        .filter_map(|k| k.strip_prefix(META_PREFIX))
        .filter_map(|name| {
            let (p, a) = name.split_once('/')?;
            let (provider, account) = (AuthProviderId::new(p).ok()?, AccountId::new(a).ok()?);
            let record = record_of(&map, &entry(META_PREFIX, &provider, &account))
                .ok()
                .flatten()?;
            let has_refresh_token = map.contains_key(&entry(REFRESH_PREFIX, &provider, &account));
            Some(SessionSummary {
                provider,
                account,
                record,
                has_refresh_token,
            })
        })
        .collect())
}

/// Deletes the account's access token, refresh token and metadata in one atomic write.
pub fn remove_session(
    paths: &AppPaths,
    provider: &AuthProviderId,
    account: &AccountId,
) -> Result<(), AppError> {
    mutate(paths, |map| {
        map.remove(&entry(META_PREFIX, provider, account))
            .ok_or(AuthError::AccountNotFound)?;
        map.remove(&entry(ACCESS_PREFIX, provider, account));
        map.remove(&entry(REFRESH_PREFIX, provider, account));
        Ok(())
    })
}
