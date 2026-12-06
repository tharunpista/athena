//! Auth policy entries inside the one encrypted vault map: `policy:<provider>` holds the JSON
//! `AuthMode` for that provider and `policy:*` the global default. The names hold `:`, so the
//! API-key code never reads them. Every change is one locked, verified, atomic write (`mutate`).

use zeroize::Zeroizing;

use super::accounts::mutate;
use super::{load_all, Store};
use crate::auth::policy::AuthMode;
use crate::auth::AuthError;
use crate::config::AppPaths;
use crate::error::AppError;

const PREFIX: &str = "policy:";
/// The entry name of the global default; no provider id can hold `*`.
pub const GLOBAL: &str = "*";

fn entry(name: &str) -> String {
    format!("{PREFIX}{name}")
}

fn parse(json: &str) -> Result<AuthMode, AuthError> {
    serde_json::from_str(json).map_err(|_| AuthError::CorruptMetadata)
}

/// The stored mode for `name` (a provider id or `*`). An entry that does not parse is its error,
/// never "no policy": a damaged policy must not read as the permissive default.
pub fn get(paths: &AppPaths, name: &str) -> Result<Option<Result<AuthMode, AuthError>>, AppError> {
    Ok(get_in(&load_all(paths)?, name))
}

/// As `get`, over a vault map already read.
pub fn get_in(map: &Store, name: &str) -> Option<Result<AuthMode, AuthError>> {
    map.get(&entry(name)).map(|json| parse(json))
}

/// One stored entry: its name and the mode, or the error that made it unreadable.
pub type Stored = (String, Result<AuthMode, AuthError>);

/// Every stored entry by name; one that does not parse is reported as its error.
pub fn list(paths: &AppPaths) -> Result<Vec<Stored>, AppError> {
    let map = load_all(paths)?;
    Ok(map
        .iter()
        .filter_map(|(key, json)| Some((key.strip_prefix(PREFIX)?.to_owned(), parse(json))))
        .collect())
}

/// Stores `mode`. An existing entry that cannot be read fails the write and stays as it was, so
/// a damaged policy is repaired only by an explicit `reset`.
pub fn set(paths: &AppPaths, name: &str, mode: &AuthMode) -> Result<(), AppError> {
    let json = serde_json::to_string(mode).map_err(|_| AuthError::CorruptMetadata)?;
    mutate(paths, |map| {
        let key = entry(name);
        if let Some(old) = map.get(&key) {
            parse(old)?;
        }
        map.insert(key, Zeroizing::new(json));
        Ok(())
    })
}

/// Removes the entry (readable or not); `Ok(false)` when there was none.
pub fn reset(paths: &AppPaths, name: &str) -> Result<bool, AppError> {
    mutate(paths, |map| Ok(map.remove(&entry(name)).is_some()))
}

/// Test only: an entry that does not parse, as a damaged or hand-edited vault could hold.
#[cfg(test)]
pub(crate) fn corrupt_for_test(paths: &AppPaths, name: &str) {
    mutate(paths, |map| {
        map.insert(entry(name), Zeroizing::new("{not json".to_owned()));
        Ok(())
    })
    .unwrap();
}
