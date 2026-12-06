//! Local endpoints inside the one encrypted vault map. Per account two entries, neither read by
//! the API-key code (their names hold `:`): `local-meta:<provider>/<account>` is the secret-free
//! `LocalRecord` JSON and `local-token:<provider>/<account>` is the bearer token, a plain vault
//! string so no secret is ever serialised by a type of ours. Connecting also selects the account
//! (`sel:<provider>`). Every change is one locked, verified, atomic write (`mutate`).

use std::collections::BTreeMap;

use zeroize::Zeroizing;

use super::accounts::{clear_selection, mutate, select_key, selected_account};
use super::{load_all, Store};
use crate::auth::local::{LocalEndpoint, LocalError, LocalRecord};
use crate::auth::{AccountId, AuthError, AuthProviderId};
use crate::config::{AppPaths, ProviderEntry};
use crate::error::AppError;
use crate::provider;

const META_PREFIX: &str = "local-meta:";
const TOKEN_PREFIX: &str = "local-token:";

fn entry(prefix: &str, provider: &AuthProviderId, account: &AccountId) -> String {
    format!("{prefix}{provider}/{account}")
}

fn parse(json: &str) -> Result<LocalRecord, AuthError> {
    serde_json::from_str(json).map_err(|_| AuthError::CorruptMetadata)
}

fn write(
    paths: &AppPaths,
    (provider, account): (&AuthProviderId, &AccountId),
    record: &LocalRecord,
    token: Option<&Zeroizing<String>>,
) -> Result<(), AppError> {
    let json = serde_json::to_string(record).map_err(|_| AuthError::CorruptMetadata)?;
    mutate(paths, |map| {
        let token_key = entry(TOKEN_PREFIX, provider, account);
        map.remove(&token_key);
        if let Some(t) = token {
            map.insert(token_key, t.clone());
        }
        map.insert(entry(META_PREFIX, provider, account), Zeroizing::new(json));
        map.insert(select_key(provider), Zeroizing::new(account.to_string()));
        Ok(())
    })
}

/// Stores the endpoint (replacing an earlier one, which a fresh connect supersedes), its token in
/// a separate entry, and selects the account for the provider.
pub fn save(paths: &AppPaths, endpoint: &LocalEndpoint) -> Result<(), AppError> {
    let ids = (endpoint.provider(), endpoint.account());
    write(paths, ids, endpoint.record(), endpoint.token())
}

/// Test only: a record stored as is, as a hand-edited vault could hold.
#[cfg(test)]
pub(crate) fn save_raw_for_test(paths: &AppPaths, endpoint: &LocalEndpoint, record: &LocalRecord) {
    write(
        paths,
        (endpoint.provider(), endpoint.account()),
        record,
        None,
    )
    .unwrap();
}

/// The selected account's record, checked against the endpoint policy and registered with the
/// transport, without copying its token: the provider table needs only the URL. A request still
/// loads and checks the token through `selected`.
fn record_in(
    map: &Store,
    provider: &AuthProviderId,
    account: &AccountId,
) -> Result<Option<LocalRecord>, AppError> {
    let Some(json) = map.get(&entry(META_PREFIX, provider, account)) else {
        return Ok(None);
    };
    let record = parse(json)?;
    if provider::is_cloud_provider(provider.as_str()) {
        return Err(LocalError::CloudProvider.into());
    }
    provider::validate_local_endpoint_url(&record.base_url, record.allow_non_loopback)
        .map_err(LocalError::UrlRefused)?;
    provider::register_local_endpoint(&record.base_url, record.allow_non_loopback);
    Ok(Some(record))
}

fn endpoint_in(
    map: &Store,
    provider: &AuthProviderId,
    account: &AccountId,
) -> Result<Option<LocalEndpoint>, AppError> {
    let Some(json) = map.get(&entry(META_PREFIX, provider, account)) else {
        return Ok(None);
    };
    let record = parse(json)?;
    let token = map
        .get(&entry(TOKEN_PREFIX, provider, account))
        .map(|t| Zeroizing::new(String::clone(t)));
    // The policy is checked again on every load, so an edited record cannot widen it.
    let endpoint = LocalEndpoint::new(provider.clone(), account.clone(), record, token)?;
    // From here `Agents::route` sends requests to this origin through the endpoint policy.
    let record = endpoint.record();
    provider::register_local_endpoint(&record.base_url, record.allow_non_loopback);
    Ok(Some(endpoint))
}

/// The provider's selected-account endpoint, when it has one. A record that fails the policy or
/// does not parse is an error, never "no endpoint".
pub fn selected(
    paths: &AppPaths,
    provider: &AuthProviderId,
) -> Result<Option<LocalEndpoint>, AppError> {
    selected_in(&load_all(paths)?, provider)
}

/// As `selected`, over a vault map already read.
pub fn selected_in(
    map: &Store,
    provider: &AuthProviderId,
) -> Result<Option<LocalEndpoint>, AppError> {
    endpoint_in(map, provider, &selected_account(map, provider))
}

fn split(name: &str) -> Option<(AuthProviderId, AccountId)> {
    let (p, a) = name.split_once('/')?;
    Some((AuthProviderId::new(p).ok()?, AccountId::new(a).ok()?))
}

/// Every stored endpoint, ordered by provider then account, without tokens. Entries that do not
/// parse are skipped.
pub fn list(paths: &AppPaths) -> Result<Vec<(AuthProviderId, AccountId, LocalRecord)>, AppError> {
    let map = load_all(paths)?;
    Ok(map
        .iter()
        .filter_map(|(key, json)| {
            let (p, a) = split(key.strip_prefix(META_PREFIX)?)?;
            Some((p, a, parse(json).ok()?))
        })
        .collect())
}

/// Deletes the record and its token, and the selection when it pointed at this account. The removed
/// URL leaves the transport registry; what remains is registered again, since an origin may be
/// shared by another endpoint.
pub fn remove(
    paths: &AppPaths,
    provider: &AuthProviderId,
    account: &AccountId,
) -> Result<(), AppError> {
    let removed = load_all(paths)?
        .get(&entry(META_PREFIX, provider, account))
        .and_then(|json| parse(json).ok())
        .map(|record| record.base_url);
    mutate(paths, |map| {
        map.remove(&entry(META_PREFIX, provider, account))
            .ok_or(AuthError::AccountNotFound)?;
        map.remove(&entry(TOKEN_PREFIX, provider, account));
        if selected_account(map, provider) == *account {
            clear_selection(map, provider.as_str());
        }
        Ok(())
    })?;
    if let Some(url) = removed {
        provider::unregister_local_endpoint(&url);
    }
    for (_, _, record) in list(paths)? {
        provider::register_local_endpoint(&record.base_url, record.allow_non_loopback);
    }
    Ok(())
}

/// Makes each provider's selected endpoint the provider's `base_url`, so every command that
/// resolves a provider URL from the config (discovery, exec, chat) reaches it, and registers it
/// with the transport. An endpoint wins over a configured URL for the same provider.
pub fn merge_into(
    paths: &AppPaths,
    providers: &mut BTreeMap<String, ProviderEntry>,
) -> Result<(), AppError> {
    let map = load_all(paths)?;
    let names: Vec<AuthProviderId> = map
        .keys()
        .filter_map(|key| split(key.strip_prefix(META_PREFIX)?).map(|(p, _)| p))
        .collect();
    for provider in names {
        let Some(record) = record_in(&map, &provider, &selected_account(&map, &provider))? else {
            continue;
        };
        providers.insert(
            provider.to_string(),
            ProviderEntry {
                base_url: record.base_url,
                device_url: None,
                token_url: None,
            },
        );
    }
    Ok(())
}
