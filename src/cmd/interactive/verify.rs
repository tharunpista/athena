//! The save side of `/connect`: verify live, then persist to the config, vault and cache together,
//! or persist nothing. Also credential deletion. Output carries counts and fixed codes only.

use std::collections::BTreeMap;
use std::io::Write;

use super::connect::{Acquired, Connect};
use crate::auth::oauth::{save_device_grant, Ctx, OAuthClient};
use crate::auth::policy::Route;
use crate::auth::{AccountId, AuthProviderId, AuthType};
use crate::broker::{now_unix, CredentialBroker, Lease};
use crate::cancel::CancelFlag;
use crate::catalog::scan::{self, entry_code};
use crate::catalog::{ModelEntry, ProbeConfig, State, Target};
use crate::config::{self, AppPaths, ProviderEntry, SecretString};
use crate::credentials;
use crate::error::AppError;
use crate::provider::DeviceTokens;
use crate::scanner::FingerprintKey;

type Out<'a> = (&'a mut dyn Write, &'a mut dyn Write);

/// `fp-` plus 24 hex characters, from the vault's key material; never reversible to the key.
pub(super) fn display_fingerprint(paths: &AppPaths, key: &str) -> String {
    scan::fp_key(&paths.athena_home).display(key)
}

/// The probe's key is used only under a lease minted for this connect. The lease holds the connect's
/// concurrency slot and zeroes its key on drop, so the probe's copy never outlives it.
fn probe_lease(
    broker: &CredentialBroker,
    id: &str,
    secret: Option<&SecretString>,
) -> Result<Option<Lease>, AppError> {
    let Some(secret) = secret else {
        return Ok(None);
    };
    let id =
        AuthProviderId::new(id).map_err(|_| AppError::Runtime("invalid provider id".into()))?;
    let lease = broker.mint(
        Route::Credential(AuthType::ApiKey),
        Some(secret),
        id.as_str(),
        None,
        "connect",
    )?;
    lease.ensure_live(now_unix())?;
    Ok(Some(lease))
}

/// `ModelRetired: 1, Timeout: 2`, fixed codes and counts only.
fn code_summary(entries: &[ModelEntry]) -> String {
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    for e in entries {
        *counts.entry(entry_code(e)).or_default() += 1;
    }
    if counts.is_empty() {
        return "no models listed".into();
    }
    let parts: Vec<String> = counts.iter().map(|(k, n)| format!("{k}: {n}")).collect();
    parts.join(", ")
}

fn old_key(c: &Connect, id: &str) -> Result<Option<SecretString>, AppError> {
    match c.session_keys.get(id) {
        Some(key) => Ok(Some(SecretString::new(key.expose().to_owned()))),
        None => credentials::load_credential(c.paths, id),
    }
}

/// Puts the vault back as it was before a failed save.
fn restore_key(c: &Connect, id: &str, old: Option<&SecretString>) -> Result<(), AppError> {
    match old {
        Some(key) => credentials::save_credential(c.paths, id, key),
        None => credentials::remove_credential(c.paths, id).map(|_| ()),
    }
}

/// The config entry to write. Without a credential to store, an entry is what marks the provider
/// connected on restart.
fn config_entry(
    c: &Connect,
    target: &Target,
    no_secret: bool,
    pending: Option<ProviderEntry>,
) -> Option<ProviderEntry> {
    pending.or_else(|| {
        (no_secret && !c.providers.contains_key(&target.provider)).then(|| ProviderEntry {
            base_url: target.base_url.clone(),
            device_url: None,
            token_url: None,
        })
    })
}

/// Drops the cache entries of the credential a new key replaced.
fn purge_replaced(
    c: &Connect,
    fp: &FingerprintKey,
    old_cred: Option<String>,
    secret: Option<&SecretString>,
) {
    let replaced = old_cred
        .filter(|o| secret.is_none_or(|s| *o != fp.opaque_id(scan::CRED_LABEL, s.expose())));
    if let Some(old_cred) = replaced {
        let _ = scan::purge(&c.paths.athena_home, &old_cred);
    }
}

type Restore = dyn Fn(&Connect, &str, Option<&SecretString>) -> Result<(), AppError>;

/// The OAuth account a device grant belongs to; its cache entries are keyed by it, not by token.
type Session<'a> = (&'a AuthProviderId, &'a AccountId);

/// Verified live, now written: config entry, vault key, cache. A failure rolls the earlier steps back.
fn save(
    c: &mut Connect,
    target: &Target,
    entries: Vec<ModelEntry>,
    new: (Option<SecretString>, Option<ProviderEntry>, Option<Session>),
    err: &mut dyn Write,
) -> Result<bool, AppError> {
    save_with(c, target, entries, new, err, &restore_key)
}

fn save_with(
    c: &mut Connect,
    target: &Target,
    entries: Vec<ModelEntry>,
    (secret, pending, session): (Option<SecretString>, Option<ProviderEntry>, Option<Session>),
    err: &mut dyn Write,
    restore: &Restore,
) -> Result<bool, AppError> {
    let id = target.provider.as_str();
    let old = old_key(c, id)?;
    let fp_before = scan::fp_key(&c.paths.athena_home);
    let old_cred = old
        .as_ref()
        .map(|k| fp_before.opaque_id(scan::CRED_LABEL, k.expose()));
    let entry = config_entry(c, target, secret.is_none(), pending);
    if let Some(e) = &entry {
        if let Err(e) = config::save_provider(&c.paths.config_file, id, e) {
            writeln!(err, "athena: {e}")?;
            return Ok(false);
        }
    }
    let undo_config = |c: &Connect| {
        if entry.is_some() && !c.providers.contains_key(id) {
            let _ = config::remove_provider(&c.paths.config_file, id);
        }
    };
    // A device grant is stored as an OAuth session afterwards, never as an API key.
    if let (Some(s), None) = (&secret, session) {
        if let Err(e) = credentials::save_credential(c.paths, id, s) {
            undo_config(c);
            writeln!(err, "athena: {e}")?;
            return Ok(false);
        }
    }
    let fp = scan::fp_key(&c.paths.athena_home);
    let key = session.map_or_else(
        || scan::cache_key(&fp, target),
        |ids| scan::session_cache_key(&fp, ids, &target.base_url),
    );
    if scan::store(&c.paths.athena_home, key, entries).is_err() {
        let restored = match session {
            Some(_) => Ok(()),
            None => restore(c, id, old.as_ref()),
        };
        undo_config(c);
        if restored.is_err() {
            return Err(AppError::Runtime(format!(
                "could not restore the previous key for {id}; run /connect {id} to enter it again"
            )));
        }
        writeln!(err, "could not update the model cache; nothing was saved")?;
        return Ok(false);
    }
    if session.is_none() {
        purge_replaced(c, &fp, old_cred, secret.as_ref());
    }
    if let Some(e) = entry {
        c.providers.insert(id.to_owned(), e);
    }
    // A device grant lives only in the vault session: a copy here would outlive its refresh.
    if let (Some(s), None) = (secret, session) {
        c.session_keys.insert(id.to_owned(), s);
    }
    Ok(true)
}

/// Live check of the endpoint and credential, then persist. Nothing is saved when it fails.
pub(super) fn verify_and_save(
    broker: &CredentialBroker,
    c: &mut Connect,
    (id, base_url, pending): (&str, &str, Option<ProviderEntry>),
    got: Acquired,
    (out, err): Out,
    (cancel, in_use): (&CancelFlag, Option<&str>),
) -> Result<(), AppError> {
    let (secret, grant) = match got {
        Acquired::Cancelled => return Ok(()),
        Acquired::Key(secret) => (Some(secret), None),
        Acquired::Open => (None, None),
        Acquired::Device {
            tokens,
            token_url,
            client_id,
        } => {
            let access = SecretString::new(String::clone(&tokens.access_token));
            (Some(access), Some((tokens, (token_url, client_id))))
        }
    };
    // Held until this function returns: the probe and the save both run under this lease.
    let lease = match probe_lease(broker, id, secret.as_ref()) {
        Ok(lease) => lease,
        Err(e) => {
            return Ok(writeln!(
                err,
                "credential refused ({e}); nothing was saved"
            )?)
        }
    };
    let key = match &lease {
        Some(lease) => lease
            .http_key()?
            .map(|k| SecretString::new(k.expose().to_owned())),
        None => None,
    };
    let target = Target {
        provider: id.to_owned(),
        base_url: base_url.to_owned(),
        key,
    };
    let Some(entries) = probe_target(c, &target, (cancel, in_use), err)? else {
        return Ok(());
    };
    let entries = scan::merge_cached(&c.paths.athena_home, &target, entries);
    let count = |state| entries.iter().filter(|m| m.state == state).count();
    let (verified, slow) = (count(State::Verified), count(State::Slow));
    let unverified = count(State::PendingVerification);
    let summary = code_summary(&entries);
    let provider =
        AuthProviderId::new(id).map_err(|_| AppError::Runtime("invalid provider id".into()))?;
    let account = AccountId::default();
    let session = grant.as_ref().map(|_| (&provider, &account));
    if !save(c, &target, entries, (secret, pending, session), err)? {
        return Ok(());
    }
    if let Some((tokens, (token_url, client_id))) = &grant {
        let endpoint = (token_url.as_str(), client_id.as_deref().unwrap_or_default());
        if let Err(e) = store_login(c, (&provider, &account), (tokens, endpoint), cancel) {
            c.session_keys.remove(id);
            writeln!(err, "could not store the login ({e}); sign in again")?;
            return Ok(());
        }
    }
    announce(c, id, ((verified, slow, unverified), &summary), (out, err))
}

/// Persists a verified device grant as the account's OAuth session.
fn store_login(
    c: &Connect,
    (provider, account): Session,
    (tokens, (token_url, client_id)): (&DeviceTokens, (&str, &str)),
    cancel: &CancelFlag,
) -> Result<(), AppError> {
    let fp = scan::fp_key(&c.paths.athena_home);
    let ctx = Ctx {
        agents: c.http,
        paths: c.paths,
        fp: &fp,
        cancel,
    };
    let client = OAuthClient {
        provider: provider.clone(),
        authorization_endpoint: String::new(),
        token_endpoint: token_url.to_owned(),
        revocation_endpoint: None,
        client_id: client_id.to_owned(),
        scopes: Vec::new(),
        issuer: None,
        require_iss: false,
    };
    save_device_grant(&ctx, &client, account, tokens).map(|_| ())
}

/// Lists `target`'s models and probes at least one chat model: a listing alone can accept any
/// key. `None` (after a fixed message) when nothing may be saved.
fn probe_target(
    c: &Connect,
    target: &Target,
    (cancel, in_use): (&CancelFlag, Option<&str>),
    err: &mut dyn Write,
) -> Result<Option<Vec<ModelEntry>>, AppError> {
    let cfg = ProbeConfig::on_demand(in_use);
    let entries = match scan::scan_provider(c.http, target, &cfg, cancel) {
        Ok(entries) => entries,
        Err(AppError::Cancelled) => return Err(AppError::Cancelled),
        Err(e) => {
            writeln!(
                err,
                "could not verify the connection ({e}); nothing was saved"
            )?;
            return Ok(None);
        }
    };
    // The listing worked and a chat probe was not refused, so the credential is good enough.
    if entries.is_empty() {
        writeln!(err, "no models listed; nothing was saved")?;
        return Ok(None);
    }
    Ok(Some(entries))
}

/// The closing lines of a saved connect: counts and the credential fingerprint only.
fn announce(
    c: &Connect,
    id: &str,
    ((verified, slow, unverified), summary): ((usize, usize, usize), &str),
    (out, err): Out,
) -> Result<(), AppError> {
    if verified + slow == 0 {
        writeln!(
            err,
            "no model verified yet ({summary}); models are checked as you use them, or run /refresh-models --probe"
        )?;
    }
    let fp = c.session_keys.get(id).map_or_else(String::new, |k| {
        format!(", credential {}", display_fingerprint(c.paths, k.expose()))
    });
    writeln!(
        out,
        "connected {id} ({verified} models verified, {slow} slow, {unverified} unverified{fp}) — run /models to choose a model"
    )?;
    Ok(())
}

/// Removes the credential from the vault and session, and its cache entries.
pub(super) fn delete_credential(
    c: &mut Connect,
    id: &str,
    out: &mut dyn Write,
) -> Result<(), AppError> {
    let old = old_key(c, id)?;
    let fp = scan::fp_key(&c.paths.athena_home);
    let cred = old.map(|k| fp.opaque_id(scan::CRED_LABEL, k.expose()));
    c.session_keys.remove(id);
    credentials::remove_credential(c.paths, id)?;
    if let Some(cred) = cred {
        scan::purge(&c.paths.athena_home, &cred)
            .map_err(|_| AppError::Runtime("could not update the model cache".into()))?;
    }
    writeln!(out, "disconnected {id}")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::provider::Agents;

    const OLD: &str = "sk-test-OLDKEY-0001";
    const NEW: &str = "sk-test-NEWKEY-0002";

    struct Home(std::path::PathBuf);

    impl Drop for Home {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn paths(tag: &str) -> (Home, AppPaths) {
        let dir = std::env::temp_dir().join(format!("athena-verify-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let paths = AppPaths {
            athena_home: dir.clone(),
            config_file: dir.join("config.toml"),
            sessions_dir: dir.clone(),
        };
        (Home(dir), paths)
    }

    fn target() -> Target {
        Target {
            provider: "ollama".into(),
            base_url: "http://127.0.0.1:9".into(),
            key: Some(SecretString::new(NEW.into())),
        }
    }

    /// A cache path that is a directory: the cache update cannot succeed.
    fn break_cache(paths: &AppPaths) {
        std::fs::create_dir(crate::catalog::cache::cache_path(&paths.athena_home)).unwrap();
    }

    fn run_save(tag: &str, restore: &Restore) -> (Result<bool, AppError>, String, Option<String>) {
        let (_home, paths) = paths(tag);
        credentials::save_credential(&paths, "ollama", &SecretString::new(OLD.into())).unwrap();
        break_cache(&paths);
        let http = Agents::new(5);
        let mut c = Connect {
            providers: BTreeMap::new(),
            paths: &paths,
            http: &http,
            env: &|_| None,
            session_keys: BTreeMap::new(),
            subscription: None,
        };
        let mut err = Vec::new();
        let secret = Some(SecretString::new(NEW.into()));
        let result = save_with(
            &mut c,
            &target(),
            Vec::new(),
            (secret, None, None),
            &mut err,
            restore,
        );
        let kept = credentials::load_credential(&paths, "ollama").unwrap();
        let kept = kept.map(|k| k.expose().to_owned());
        (result, String::from_utf8(err).unwrap(), kept)
    }

    #[test]
    fn a_failed_rollback_is_an_error_naming_the_provider_and_no_key() {
        let failing = |_: &Connect, _: &str, _: Option<&SecretString>| {
            Err(AppError::Runtime(format!("vault down {OLD}")))
        };
        let (result, err, _) = run_save("rollback-fail", &failing);
        let text = format!("{:?}", result.expect_err("a lost restore must be reported"));
        assert!(
            text.contains("previous key") && text.contains("ollama"),
            "{text}"
        );
        assert!(!text.contains(OLD) && !text.contains(NEW), "{text}");
        assert!(!err.contains(OLD) && !err.contains(NEW), "{err}");
    }

    #[test]
    fn a_successful_rollback_restores_the_old_key_and_reports_nothing_saved() {
        let (result, err, kept) = run_save("rollback-ok", &restore_key);
        assert!(!result.unwrap(), "{err}");
        assert_eq!(kept.as_deref(), Some(OLD));
        assert!(err.contains("nothing was saved"), "{err}");
    }
}
