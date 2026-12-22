//! Stored and environment credentials. Stored keys live only in the encrypted vault
//! (`ATHENA_HOME/credentials.vault`); a plaintext `credentials.json` is migrated on first access.

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Write};
use std::path::Path;

use zeroize::Zeroizing;

use crate::auth::{validate_api_key, AccountId, AuthError, AuthProviderId};
use crate::config::{AppPaths, Env, SecretString};
use crate::error::AppError;
use crate::vault::{self, Envelope, KekSource, Lock, Plaintext, VaultError};

mod accounts;
pub mod local;
pub mod oauth;
pub mod policy;
pub mod subscription;
pub use accounts::{
    account_secret, delete_account, list_accounts, register_account, revoke_credential,
    rotate_api_key, select_account, unix_now, update_expiry,
};

/// The vault map; every value, key text included, is wiped when it is dropped.
pub type Store = BTreeMap<String, Zeroizing<String>>;

const VAULT_FILE: &str = "credentials.vault";
// The legacy plaintext file, now only migration input.
const FILE_NAME: &str = "credentials.json";

#[derive(Debug, PartialEq, Eq)]
pub enum AuthSource {
    Env(String),
    Stored,
}

/// Uppercase ASCII alphanumerics kept, everything else `_`, then `_API_KEY`.
pub fn env_var_name(provider: &str) -> String {
    let name: String = provider
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_uppercase()
            } else {
                '_'
            }
        })
        .collect();
    format!("{name}_API_KEY")
}

/// The generic key, which names no provider: only `exec -m provider/model` may use it.
pub const GENERIC_KEY_VAR: &str = "ATHENA_API_KEY";

/// `ATHENA_<PROVIDER>_API_KEY`, then `<PROVIDER>_API_KEY`: the variables that belong to `provider`.
pub fn provider_env_vars(provider: &str) -> [String; 2] {
    let plain = env_var_name(provider);
    [format!("ATHENA_{plain}"), plain]
}

/// The first of `provider`'s own variables that is set and non-empty.
pub fn env_var_for(provider: &str, env: Env) -> Option<String> {
    provider_env_vars(provider)
        .into_iter()
        .find(|var| env(var).is_some_and(|v| !v.is_empty()))
}

/// One stderr line when the generic key is set but this command will not use it.
pub fn note_generic_key_ignored(env: Env, err: &mut dyn std::io::Write) {
    if env(GENERIC_KEY_VAR).is_some_and(|v| !v.is_empty()) {
        let _ = writeln!(
            err,
            "athena: {GENERIC_KEY_VAR} is ignored here; set ATHENA_<PROVIDER>_API_KEY per provider"
        );
    }
}

/// The provider's own env variable, then the stored credential. `ATHENA_API_KEY` is never read, so
/// one key can never be offered to several providers. The vault is read only when no variable matched.
/// Production reads a key only after the auth policy chose it (`auth::policy::resolve`); this is
/// the baseline lookup the tests compare against.
#[cfg(test)]
pub fn lookup(
    provider: &str,
    env: Env,
    paths: &AppPaths,
) -> Result<Option<(AuthSource, SecretString)>, AppError> {
    lookup_for(&AuthProviderId::new(provider)?, env, paths)
}

/// As `lookup`, for a validated provider id.
pub fn lookup_for(
    provider: &AuthProviderId,
    env: Env,
    paths: &AppPaths,
) -> Result<Option<(AuthSource, SecretString)>, AppError> {
    if let Some(var) = env_var_for(provider.as_str(), env) {
        let value = env(&var).unwrap_or_default();
        return Ok(Some((AuthSource::Env(var), SecretString::new(value))));
    }
    Ok(load_credential_for(paths, provider)?.map(|key| (AuthSource::Stored, key)))
}

/// `found` when a key was found. Otherwise the provider's OAuth session, as a bearer token that is
/// refreshed first when due. Precedence is therefore env, then the stored API key, then the
/// session. A revoked or refused session is an error: it never reads as "no credential". A
/// selected subscription is `UnsupportedOperation`: it never yields a secret. A selected local
/// endpoint comes first and is final: its token for a bearer endpoint, nothing (so no header) for
/// one without authentication, whatever else is set.
/// (Refresh cannot be cancelled with Ctrl+C here; the agents' HTTP timeout bounds it.)
/// This is the precedence `AnyConfigured` reproduces; production now goes through
/// `auth::policy::resolve`, so only the baseline tests call it.
#[cfg(test)]
pub fn or_session(
    found: Option<(AuthSource, SecretString)>,
    provider: &AuthProviderId,
    paths: &AppPaths,
    agents: &Agents,
) -> Result<Option<(AuthSource, SecretString)>, AppError> {
    if let Some(endpoint) = local::selected(paths, provider)? {
        let token = endpoint
            .token()
            .map(|t| SecretString::new(String::clone(t)));
        return Ok(token.map(|t| (AuthSource::Stored, t)));
    }
    if found.is_some() {
        return Ok(found);
    }
    if subscription::selected(paths, provider)?.is_some() {
        // A subscription has no key to resolve: the refusal is the answer.
        let secret = AuthCapabilities::CLI_SUBSCRIPTION.extract_secret()?;
        return Ok(Some((AuthSource::Stored, secret)));
    }
    let fp = scan::fp_key(&paths.athena_home);
    let cancel = CancelFlag::new();
    let ctx = Ctx {
        agents,
        paths,
        fp: &fp,
        cancel: &cancel,
    };
    Ok(session_bearer(&ctx, provider)?.map(|key| (AuthSource::Stored, key)))
}

#[cfg(test)]
/// `Unverified` for a found key (nothing has been checked against the provider yet);
/// `MissingCredential` when none was found.
pub fn auth_status(found: Option<&(AuthSource, SecretString)>) -> Result<AuthStatus, AuthError> {
    found
        .map(|_| AuthStatus::Unverified)
        .ok_or(AuthError::MissingCredential)
}

/// The user-facing text for `AuthError::MissingCredential` where the provider is known.
pub fn missing_credential(provider: &str) -> AppError {
    AppError::Config(format!(
        "no credential for provider `{provider}`: run `athena auth login {provider}`"
    ))
}

/// As `lookup`, but `ATHENA_API_KEY` wins. Only for a command that names exactly one provider
/// (`exec -m provider/model`), and only for that provider.
pub fn lookup_for_exec(
    provider: &str,
    env: Env,
    paths: &AppPaths,
) -> Result<Option<(AuthSource, SecretString)>, AppError> {
    let provider = AuthProviderId::new(provider)?;
    match env(GENERIC_KEY_VAR).filter(|v| !v.is_empty()) {
        Some(value) => Ok(Some((
            AuthSource::Env(GENERIC_KEY_VAR.to_owned()),
            SecretString::new(value),
        ))),
        None => lookup_for(&provider, env, paths),
    }
}

/// `ATHENA_VAULT_PASSPHRASE` selects the passphrase KEK; otherwise the OS keyring is used.
#[cfg(not(test))]
fn with_kek<T>(f: impl FnOnce(KekSource) -> T) -> T {
    match std::env::var("ATHENA_VAULT_PASSPHRASE") {
        Ok(p) if !p.is_empty() => f(KekSource::Passphrase(&SecretString::new(p))),
        _ => f(KekSource::Keyring(&vault::OsKeyring)),
    }
}

/// Unit tests never reach the real keyring or the environment.
#[cfg(test)]
fn with_kek<T>(f: impl FnOnce(KekSource) -> T) -> T {
    use crate::vault::{KekStore, MemoryKekStore};
    static FAKE: std::sync::LazyLock<MemoryKekStore> = std::sync::LazyLock::new(|| {
        let store = MemoryKekStore::default();
        // Seeded up front: tests with different homes share it and must not race to create it.
        store.set(&format!("{}=", "A".repeat(43))).unwrap();
        store
    });
    f(KekSource::Keyring(&*FAKE))
}

fn app_error(err: VaultError) -> AppError {
    match err {
        VaultError::Io => AppError::Runtime(err.to_string()),
        _ => AppError::Config(err.to_string()),
    }
}

/// The whole vault map: default-account keys by provider plus the account and metadata entries.
fn load_all(paths: &AppPaths) -> Result<Store, AppError> {
    with_kek(|kek| load_from(&paths.athena_home, kek)).map_err(app_error)
}

/// What key each provider uses right now: the selected account's key where the provider has a
/// selection, the default account's key otherwise, the same answer `load_credential_for` gives.
/// A provider whose resolved account is revoked, expired or corrupt is omitted, never replaced
/// by another account's key. A missing vault is an empty map; nothing is created. Errors never
/// quote any file.
#[cfg(test)]
pub fn load_credentials(paths: &AppPaths) -> Result<Store, AppError> {
    Ok(accounts::effective_keys(
        &load_all(paths)?,
        accounts::unix_now()?,
    ))
}

/// The providers with a usable key on their selected account, by name only. Menus use this for
/// "connected" marks, so a provider's key value is never copied out for a menu.
pub fn key_presence(paths: &AppPaths) -> Result<std::collections::BTreeSet<String>, AppError> {
    Ok(accounts::key_providers(
        &load_all(paths)?,
        accounts::unix_now()?,
    ))
}

/// Whether any credential store file exists. Opens nothing, so it can never ask for the keyring.
pub fn store_exists(paths: &AppPaths) -> Result<bool, AppError> {
    let exists = |name| vault::exists(&paths.athena_home, name).map_err(app_error);
    Ok(exists(VAULT_FILE)? || exists(FILE_NAME)?)
}

/// One decrypted read of the vault, shared by every metadata lookup of one policy decision, so a
/// decision costs one read however many credential types it inspects.
pub fn snapshot(paths: &AppPaths) -> Result<Store, AppError> {
    load_all(paths)
}

/// Whether the selected account in `map` holds an API key, and whether it is usable at `now`; the
/// key itself is not read out.
pub fn api_key_status(
    map: &Store,
    provider: &AuthProviderId,
    now: u64,
) -> Option<Result<(), AuthError>> {
    accounts::key_status(map, provider, now)
}

pub fn load_credential(paths: &AppPaths, provider: &str) -> Result<Option<SecretString>, AppError> {
    load_credential_for(paths, &AuthProviderId::new(provider)?)
}

pub fn load_credential_for(
    paths: &AppPaths,
    provider: &AuthProviderId,
) -> Result<Option<SecretString>, AppError> {
    let map = load_all(paths)?;
    Ok(accounts::resolve_selected(
        &map,
        provider,
        accounts::unix_now()?,
    )?)
}

pub fn save_credential(
    paths: &AppPaths,
    provider: &str,
    key: &SecretString,
) -> Result<(), AppError> {
    save_credential_for(paths, &AuthProviderId::new(provider)?, key).map(|_| ())
}

/// Stores a validated key as the default account's. Replacing the key starts it fresh: its
/// metadata (revocation, expiry) and any account selection are cleared. Returns whether the
/// replaced key had been revoked, so the caller can say so.
pub fn save_credential_for(
    paths: &AppPaths,
    provider: &AuthProviderId,
    key: &SecretString,
) -> Result<bool, AppError> {
    validate_api_key(key.expose())?;
    with_kek(|kek| save_to(&paths.athena_home, kek, provider.as_str(), key)).map_err(app_error)
}

/// `Ok(false)` when there was nothing to remove.
pub fn remove_credential(paths: &AppPaths, provider: &str) -> Result<bool, AppError> {
    remove_credential_for(paths, &AuthProviderId::new(provider)?)
}

pub fn remove_credential_for(
    paths: &AppPaths,
    provider: &AuthProviderId,
) -> Result<bool, AppError> {
    with_kek(|kek| remove_from(&paths.athena_home, kek, provider.as_str())).map_err(app_error)
}

fn load_from(home: &Path, kek: KekSource) -> Result<Store, VaultError> {
    if vault::exists(home, FILE_NAME)? {
        let _lock = Lock::acquire(home)?;
        migrate(home, kek)?;
    }
    read_vault(home, kek)
}

fn save_to(
    home: &Path,
    kek: KekSource,
    provider: &str,
    key: &SecretString,
) -> Result<bool, VaultError> {
    let _lock = Lock::acquire(home)?;
    migrate(home, kek)?;
    let mut map = read_vault(home, kek)?;
    let was_revoked = accounts::default_key_revoked(&map, provider);
    map.insert(provider.to_owned(), Zeroizing::new(key.expose().to_owned()));
    // A replaced key starts fresh: it is no longer the revoked or expiring one.
    accounts::forget_metadata(&mut map, provider, &AccountId::default());
    accounts::clear_selection(&mut map, provider);
    write_vault(home, kek, &map)?;
    Ok(was_revoked)
}

fn remove_from(home: &Path, kek: KekSource, provider: &str) -> Result<bool, VaultError> {
    // Checked before locking so that removing from nothing creates nothing.
    if !vault::exists(home, VAULT_FILE)? && !vault::exists(home, FILE_NAME)? {
        return Ok(false);
    }
    let _lock = Lock::acquire(home)?;
    migrate(home, kek)?;
    let mut map = read_vault(home, kek)?;
    let had_key = map.remove(provider).is_some();
    accounts::forget_metadata(&mut map, provider, &AccountId::default());
    if !had_key {
        return Ok(false);
    }
    write_vault(home, kek, &map)?;
    Ok(true)
}

/// Re-encrypts the vault under a fresh DEK. The old file stays until the new one decrypts back to
/// the same credentials. `Ok(false)` when there is no vault.
pub fn rotate_vault_key(paths: &AppPaths) -> Result<bool, AppError> {
    with_kek(|kek| rotate_vault_key_with(&paths.athena_home, kek)).map_err(app_error)
}

fn rotate_vault_key_with(home: &Path, kek: KekSource) -> Result<bool, VaultError> {
    if !vault::exists(home, VAULT_FILE)? && !vault::exists(home, FILE_NAME)? {
        return Ok(false);
    }
    let _lock = Lock::acquire(home)?;
    migrate(home, kek)?;
    let Some(bytes) = vault::read_file(home, VAULT_FILE)? else {
        return Ok(false);
    };
    let map = decode(&bytes, kek)?;
    let rotated = vault::rotate_dek(&Envelope::parse(&bytes)?, kek)?.to_bytes()?;
    vault::write_file(home, VAULT_FILE, &rotated, |written| {
        (decode(written, kek)? == map)
            .then_some(())
            .ok_or(VaultError::Corrupt)
    })?;
    Ok(true)
}

fn decode(bytes: &[u8], kek: KekSource) -> Result<Store, VaultError> {
    let plain: Plaintext = vault::open(&Envelope::parse(bytes)?, kek)?;
    serde_json::from_slice(plain.expose()).map_err(|_| VaultError::Corrupt)
}

fn read_vault(home: &Path, kek: KekSource) -> Result<Store, VaultError> {
    match vault::read_file(home, VAULT_FILE)? {
        Some(bytes) => decode(&bytes, kek),
        None => Ok(BTreeMap::new()),
    }
}

/// The new vault replaces the old one only after it decrypts back to the same credentials.
fn write_vault(home: &Path, kek: KekSource, map: &Store) -> Result<(), VaultError> {
    let json = Zeroizing::new(serde_json::to_vec(map).map_err(|_| VaultError::Corrupt)?);
    let bytes = vault::seal(&json, kek)?.to_bytes()?;
    vault::write_file(home, VAULT_FILE, &bytes, |written| {
        let back = decode(written, kek)?;
        let same = back.len() == map.len()
            && map.iter().all(|(provider, key)| {
                back.get(provider)
                    .is_some_and(|found| vault::same_secret(found, key))
            });
        same.then_some(()).ok_or(VaultError::Corrupt)
    })
}

/// Moves a plaintext `credentials.json` into the vault (its entries win over older vault
/// ones). The file is removed only after the vault verifies. Call with the lock held.
fn migrate(home: &Path, kek: KekSource) -> Result<(), VaultError> {
    let Some(bytes) = vault::read_file(home, FILE_NAME)? else {
        return Ok(());
    };
    // A BOM is what Windows PowerShell 5 adds when a user edits the file by hand.
    let json = bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(&bytes);
    let plain: Store = serde_json::from_slice(json).map_err(|_| VaultError::BadPlaintext)?;
    let mut map = read_vault(home, kek)?;
    map.extend(plain);
    write_vault(home, kek, &map)?;
    wipe_then(&home.join(FILE_NAME), |path| fs::remove_file(path)).map_err(|_| VaultError::Io)
}

/// Overwrites the file with zeros and syncs, then calls `remove`, so the plaintext is not left at
/// the old path. Limit: SSDs and journaling file systems can still retain copies elsewhere.
/// `remove` runs even if the wipe failed (the vault already holds the keys); the wipe error wins.
fn wipe_then(path: &Path, remove: impl FnOnce(&Path) -> io::Result<()>) -> io::Result<()> {
    let wiped = fs::metadata(path).and_then(|meta| {
        let mut file = fs::OpenOptions::new().write(true).open(path)?;
        file.write_all(&vec![0u8; meta.len() as usize])?;
        file.sync_all()
    });
    remove(path)?;
    wiped
}

#[cfg(test)]
use {
    crate::auth::oauth::{session_bearer, Ctx},
    crate::auth::subscription::AuthCapabilities,
    crate::auth::AuthStatus,
    crate::cancel::CancelFlag,
    crate::catalog::scan,
    crate::provider::Agents,
};

#[cfg(test)]
mod tests;
