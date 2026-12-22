//! `athena auth`: login, logout, status.

use std::collections::BTreeMap;
use std::io::{BufRead, Read, Write};

use crate::auth::policy::{self, Decision, Refusal, Request, Route};
use crate::auth::{AccountId, AuthError, AuthProviderId, AuthType};
use crate::catalog::scan;
use crate::cli::{AuthCommand, Cli, TerminalCaps};
use crate::config::{process_env, AppPaths, Config, Env, ProviderEntry, SecretString};
use crate::credentials;
use crate::error::AppError;
use crate::provider;
use crate::scanner::FingerprintKey;
use crate::vault;
use zeroize::Zeroizing;

const MAX_KEY_BYTES: u64 = 8 * 1024;

pub fn run(cli: &Cli, action: &AuthCommand, caps: TerminalCaps) -> Result<(), AppError> {
    let cwd = std::env::current_dir()?;
    let paths = AppPaths::from_lookup(&process_env, &cwd)?;
    let mut out = std::io::stdout();
    if let AuthCommand::Status = action {
        let config = Config::load(cli, None, &cwd)?;
        return run_status(&config.providers, &paths, &process_env, &mut out);
    }
    dispatch(
        action,
        &paths,
        caps,
        (&process_env, std::io::stdin().lock()),
        &mut out,
    )
}

/// Every `auth` command except `status`, with env, stdin, writer and paths injected.
fn dispatch(
    action: &AuthCommand,
    paths: &AppPaths,
    caps: TerminalCaps,
    (env, stdin): (Env, impl BufRead),
    out: &mut impl Write,
) -> Result<(), AppError> {
    match action {
        AuthCommand::Login { provider, from_env } => {
            let key = read_key(from_env.as_deref(), env, caps.stdin_tty, stdin)?;
            let id = AuthProviderId::new(provider)?;
            let replaced = ending(paths, &id, &AccountId::default(), || {
                credentials::save_credential_for(paths, &id, &key)
            })?;
            let note = if replaced {
                " (replaced a revoked key)"
            } else {
                ""
            };
            writeln!(out, "saved credential for {provider}{note}")?;
        }
        AuthCommand::Logout { provider } => {
            let id = AuthProviderId::new(provider)?;
            let removed = ending(paths, &id, &AccountId::default(), || {
                credentials::remove_credential_for(paths, &id)
            })?;
            if removed {
                writeln!(out, "removed stored credential for {provider}")?;
            } else {
                writeln!(out, "no stored credential for {provider}")?;
            }
        }
        AuthCommand::Oauth { action } => super::auth_oauth::run(action, paths, out)?,
        AuthCommand::Subscription { action } => super::auth_subscription::run(action, paths, out)?,
        AuthCommand::Local { action } => {
            super::auth_local::run(action, paths, caps, (env, stdin), out)?
        }
        AuthCommand::Policy { action } => super::auth_policy::run(action, paths, out)?,
        account_action => run_account(account_action, paths, caps, (env, stdin), out)?,
    }
    Ok(())
}

/// One line per known provider: where its usable credential comes from, or why it has none, and
/// an indented line with the policy mode and the credential types it left unused (names only).
fn run_status(
    providers: &BTreeMap<String, ProviderEntry>,
    paths: &AppPaths,
    env: Env,
    out: &mut impl Write,
) -> Result<(), AppError> {
    for name in provider::known_providers(providers) {
        let (source, note) = active_source(&name, env, paths)?;
        writeln!(out, "{name}: {source}")?;
        writeln!(out, "  {note}")?;
    }
    Ok(())
}

/// The source a request would use, from the one policy decision every path makes, and the policy
/// note. A selected subscription outranks every key (as in exec and interactive mode); an env
/// variable it shadows is named, never its value. Asked as `exec -m` asks, so `ATHENA_API_KEY`
/// is reported exactly where exec would use it.
pub(super) fn active_source(
    name: &str,
    env: Env,
    paths: &AppPaths,
) -> Result<(String, String), AppError> {
    let id = AuthProviderId::new(name)?;
    let request = Request {
        provider: &id,
        model: None,
        requested: None,
        generic_key: true,
        session_key: None,
    };
    match policy::decide(paths, env, &request) {
        Ok(decision) => {
            let label = describe_route(&decision, credentials::env_var_for(name, env));
            let ignored: Vec<&str> = decision.ignored.iter().map(|m| m.as_str()).collect();
            let mut note = format!("policy: {}", decision.mode.describe());
            if !ignored.is_empty() {
                note.push_str(&format!("; not used: {}", ignored.join(", ")));
            }
            Ok((label, note))
        }
        Err(Refusal::Auth {
            error: AuthError::NoAllowedCredential { mode, .. },
            ..
        }) => Ok(("none".to_owned(), format!("policy: {mode}"))),
        Err(Refusal::Auth {
            error,
            mode,
            provider,
        }) => Ok((
            format!("unavailable ({error})"),
            format!("policy: {mode}; {}", policy::remedy(&provider)),
        )),
        Err(Refusal::Other(AppError::Config(reason))) => Ok((
            format!("unavailable ({reason})"),
            "policy: unknown".to_owned(),
        )),
        Err(Refusal::Other(other)) => Err(other),
    }
}

fn describe_route(decision: &Decision, env_var: Option<String>) -> String {
    match decision.route {
        Route::Credential(AuthType::ApiKey) => match &decision.env_var {
            Some(var) => format!("env: {var}"),
            None => "stored".to_owned(),
        },
        Route::Credential(AuthType::OAuth2) => "oauth".to_owned(),
        Route::Credential(AuthType::LocalEndpoint) => "local endpoint".to_owned(),
        Route::Credential(AuthType::CliSubscription) => match env_var {
            Some(var) => format!("subscription (shadows env: {var})"),
            None => "subscription".to_owned(),
        },
        Route::Unauthenticated => "none (no credential needed)".to_owned(),
    }
}

/// Derived per call, not the process-wide key: that one is fixed before a first vault exists.
pub(super) fn fingerprint_key(paths: &AppPaths) -> FingerprintKey {
    vault::env_fingerprint_material(&paths.athena_home).map_or_else(FingerprintKey::unkeyed, |m| {
        FingerprintKey::from_material(&m[..])
    })
}

/// Drops the cached models made with `key`; they must not outlive the credential.
fn purge_key(paths: &AppPaths, key: &SecretString) -> Result<(), AppError> {
    let home = &paths.athena_home;
    let credential = scan::fp_key(home).opaque_id(scan::CRED_LABEL, key.expose());
    scan::purge(home, &credential)
        .map_err(|_| AppError::Runtime("could not update the model cache".into()))
}

/// Runs `change` on an account's credential, then purges the models cached for the key the
/// account held before it, which the change revoked, replaced, expired or deleted.
fn ending<T>(
    paths: &AppPaths,
    provider: &AuthProviderId,
    account: &AccountId,
    change: impl FnOnce() -> Result<T, AppError>,
) -> Result<T, AppError> {
    let old = credentials::account_secret(paths, provider, account)?;
    let value = change()?;
    if let Some(old) = old {
        purge_key(paths, &old)?;
    }
    Ok(value)
}

fn ids(provider: &str, account: &str) -> Result<(AuthProviderId, AccountId), AppError> {
    Ok((AuthProviderId::new(provider)?, AccountId::new(account)?))
}

/// The per-account commands. Only fingerprints are ever printed, never a key.
fn run_account(
    action: &AuthCommand,
    paths: &AppPaths,
    caps: TerminalCaps,
    input: (Env, impl BufRead),
    out: &mut impl Write,
) -> Result<(), AppError> {
    let now = credentials::unix_now()?;
    match action {
        AuthCommand::Register { .. } | AuthCommand::Rotate { .. } => {
            run_key_account(action, paths, caps, now, input, out)
        }
        _ => run_manage_account(action, paths, now, out),
    }
}

/// `register` and `rotate`: the two commands that read a key.
fn run_key_account(
    action: &AuthCommand,
    paths: &AppPaths,
    caps: TerminalCaps,
    now: u64,
    (env, stdin): (Env, impl BufRead),
    out: &mut impl Write,
) -> Result<(), AppError> {
    let (rotate, provider, account, from_env, expires_at) = match action {
        AuthCommand::Register {
            provider,
            account,
            from_env,
            expires_at,
        } => (false, provider, account, from_env, expires_at),
        AuthCommand::Rotate {
            provider,
            account,
            from_env,
            expires_at,
        } => (true, provider, account, from_env, expires_at),
        AuthCommand::Login { .. }
        | AuthCommand::Logout { .. }
        | AuthCommand::Status
        | AuthCommand::Accounts { .. }
        | AuthCommand::Select { .. }
        | AuthCommand::Revoke { .. }
        | AuthCommand::Expire { .. }
        | AuthCommand::Remove { .. }
        | AuthCommand::Oauth { .. }
        | AuthCommand::Subscription { .. }
        | AuthCommand::Local { .. }
        | AuthCommand::Policy { .. } => return Ok(()),
    };
    let (p, a) = ids(provider, account)?;
    let key = read_key(from_env.as_deref(), env, caps.stdin_tty, stdin)?;
    let fp = fingerprint_key(paths);
    let verb = if rotate {
        ending(paths, &p, &a, || {
            credentials::rotate_api_key(paths, &fp, &p, &a, &key, *expires_at, now)
        })?;
        "rotated"
    } else {
        credentials::register_account(paths, &fp, &p, &a, &key, *expires_at, now)?;
        // A new account starts with no cached models, whatever an earlier use of the key left.
        purge_key(paths, &key)?;
        "registered"
    };
    writeln!(
        out,
        "{verb} {p}/{a} {}",
        fingerprint_key(paths).display(key.expose())
    )?;
    Ok(())
}

/// The commands that name an account but read no key.
fn run_manage_account(
    action: &AuthCommand,
    paths: &AppPaths,
    now: u64,
    out: &mut impl Write,
) -> Result<(), AppError> {
    let fp = fingerprint_key(paths);
    match action {
        AuthCommand::Accounts { provider } => {
            let p = AuthProviderId::new(provider)?;
            for s in credentials::list_accounts(paths, &fp, &p, now)? {
                let mark = if s.selected { "*" } else { " " };
                writeln!(out, "{mark} {} {:?}", s.cred_ref, s.status)?;
            }
        }
        AuthCommand::Select { provider, account } => {
            let (p, a) = ids(provider, account)?;
            credentials::select_account(paths, &p, &a)?;
            writeln!(out, "selected {p}/{a}")?;
        }
        AuthCommand::Revoke { provider, account } => {
            let (p, a) = ids(provider, account)?;
            ending(paths, &p, &a, || {
                credentials::revoke_credential(paths, &fp, &p, &a)
            })?;
            writeln!(out, "revoked {p}/{a}")?;
        }
        AuthCommand::Expire {
            provider,
            account,
            at,
        } => {
            let (p, a) = ids(provider, account)?;
            ending(paths, &p, &a, || {
                credentials::update_expiry(paths, &fp, &p, &a, *at, now)
            })?;
            writeln!(out, "updated expiry of {p}/{a}")?;
        }
        AuthCommand::Remove { provider, account } => {
            let (p, a) = ids(provider, account)?;
            ending(paths, &p, &a, || credentials::delete_account(paths, &p, &a))?;
            writeln!(out, "removed {p}/{a}")?;
        }
        AuthCommand::Login { .. }
        | AuthCommand::Logout { .. }
        | AuthCommand::Status
        | AuthCommand::Register { .. }
        | AuthCommand::Rotate { .. }
        | AuthCommand::Oauth { .. }
        | AuthCommand::Subscription { .. }
        | AuthCommand::Local { .. }
        | AuthCommand::Policy { .. } => {}
    }
    Ok(())
}

/// The key comes from `--from-env VAR` or one line of piped stdin; never from a terminal.
pub fn read_key(
    from_env: Option<&str>,
    env: Env,
    stdin_tty: bool,
    mut stdin: impl BufRead,
) -> Result<SecretString, AppError> {
    let key = if let Some(var) = from_env {
        Zeroizing::new(env(var).unwrap_or_default())
    } else if stdin_tty {
        return Err(AppError::Usage(
            "refusing to read a key from a terminal: pipe it on stdin or use --from-env VAR".into(),
        ));
    } else {
        let mut line = Zeroizing::new(String::new());
        (&mut stdin).take(MAX_KEY_BYTES).read_line(&mut line)?;
        line
    };
    let key = key.trim();
    if key.is_empty() {
        return Err(AppError::Usage(match from_env {
            Some(var) => format!("environment variable {var} is not set or is empty"),
            None => "no key received on stdin".to_owned(),
        }));
    }
    Ok(SecretString::new(key.to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::scan;

    fn no_env(_: &str) -> Option<String> {
        None
    }

    fn usage(r: Result<SecretString, AppError>) -> String {
        match r {
            Err(AppError::Usage(m)) => m,
            other => panic!("expected usage error, got {other:?}"),
        }
    }

    const PLANTED: &str = "sk-test-AUTHCMD-0001";
    const OTHER: &str = "sk-test-AUTHCMD-0002";
    const PIPED: TerminalCaps = TerminalCaps {
        stdin_tty: false,
        stdout_tty: false,
        stderr_tty: false,
        color: false,
    };

    /// A fresh vault home that is removed on drop; the unit-test vault uses the in-memory keyring.
    struct Home(std::path::PathBuf);

    impl Home {
        fn new(tag: &str) -> Self {
            let dir =
                std::env::temp_dir().join(format!("athena-authcmd-{tag}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            Self(dir)
        }

        fn paths(&self) -> AppPaths {
            let home = self.0.to_str().unwrap().to_owned();
            AppPaths::from_lookup(
                &move |k| (k == "ATHENA_HOME").then(|| home.clone()),
                std::path::Path::new("."),
            )
            .unwrap()
        }
    }

    impl Drop for Home {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// Everything a handler printed, plus the error text if it failed.
    struct Ran {
        printed: String,
        error: Option<String>,
    }

    impl Ran {
        fn all(&self) -> String {
            format!(
                "{}{}",
                self.printed,
                self.error.as_deref().unwrap_or_default()
            )
        }
    }

    fn keyed(action: &AuthCommand, paths: &AppPaths, now: u64, env: Env, stdin: &str) -> Ran {
        let mut out = Vec::new();
        let result = run_key_account(action, paths, PIPED, now, (env, stdin.as_bytes()), &mut out);
        Ran {
            printed: String::from_utf8(out).unwrap(),
            error: result.err().map(|e| format!("{e} / {e:?}")),
        }
    }

    fn managed(action: &AuthCommand, paths: &AppPaths, now: u64) -> Ran {
        let mut out = Vec::new();
        let result = run_manage_account(action, paths, now, &mut out);
        Ran {
            printed: String::from_utf8(out).unwrap(),
            error: result.err().map(|e| format!("{e} / {e:?}")),
        }
    }

    fn register(account: &str, expires_at: Option<u64>) -> AuthCommand {
        AuthCommand::Register {
            provider: "openai".into(),
            account: account.into(),
            from_env: None,
            expires_at,
        }
    }

    fn rotate(account: &str) -> AuthCommand {
        AuthCommand::Rotate {
            provider: "openai".into(),
            account: account.into(),
            from_env: None,
            expires_at: None,
        }
    }

    fn manage(make: fn(String, String) -> AuthCommand, account: &str) -> AuthCommand {
        make("openai".into(), account.into())
    }

    fn select(provider: String, account: String) -> AuthCommand {
        AuthCommand::Select { provider, account }
    }

    fn revoke(provider: String, account: String) -> AuthCommand {
        AuthCommand::Revoke { provider, account }
    }

    fn accounts() -> AuthCommand {
        AuthCommand::Accounts {
            provider: "openai".into(),
        }
    }

    fn resolved(paths: &AppPaths) -> Result<Option<String>, AppError> {
        credentials::load_credential(paths, "openai").map(|k| k.map(|k| k.expose().to_owned()))
    }

    const NOW: u64 = 1_000;

    #[test]
    fn register_prints_a_fingerprint_and_the_account_resolves_once_selected() {
        let home = Home::new("register");
        let paths = home.paths();
        let ran = keyed(
            &register("work", None),
            &paths,
            NOW,
            &no_env,
            &format!("{PLANTED}\n"),
        );
        assert!(ran.error.is_none(), "{}", ran.all());
        assert!(
            ran.printed.starts_with("registered openai/work fp-"),
            "{}",
            ran.printed
        );
        assert_eq!(
            resolved(&paths).unwrap(),
            None,
            "named account is not the default"
        );
        let ran = managed(&manage(select, "work"), &paths, NOW);
        assert_eq!(ran.printed, "selected openai/work\n");
        assert_eq!(resolved(&paths).unwrap().as_deref(), Some(PLANTED));
        assert!(!ran.all().contains(PLANTED));
    }

    #[test]
    fn register_reads_the_key_from_the_named_environment_variable() {
        let home = Home::new("fromenv");
        let paths = home.paths();
        let env = |k: &str| (k == "AUTHCMD_TEST_KEY").then(|| PLANTED.to_owned());
        let action = AuthCommand::Register {
            provider: "openai".into(),
            account: "work".into(),
            from_env: Some("AUTHCMD_TEST_KEY".into()),
            expires_at: None,
        };
        let ran = keyed(&action, &paths, NOW, &env, "");
        assert!(
            ran.error.is_none() && !ran.all().contains(PLANTED),
            "{}",
            ran.all()
        );
        managed(&manage(select, "work"), &paths, NOW);
        assert_eq!(resolved(&paths).unwrap().as_deref(), Some(PLANTED));
    }

    #[test]
    fn select_moves_the_marker_and_the_resolved_key_between_accounts() {
        let home = Home::new("select");
        let paths = home.paths();
        keyed(
            &register("work", None),
            &paths,
            NOW,
            &no_env,
            &format!("{PLANTED}\n"),
        );
        keyed(
            &register("home", None),
            &paths,
            NOW,
            &no_env,
            &format!("{OTHER}\n"),
        );
        let marked = |ran: &Ran| ran.printed.lines().filter(|l| l.starts_with('*')).count();
        let listed = managed(&accounts(), &paths, NOW);
        assert_eq!(listed.printed.lines().count(), 2, "{}", listed.printed);
        assert_eq!(
            marked(&listed),
            0,
            "no account selected yet: {}",
            listed.printed
        );
        managed(&manage(select, "home"), &paths, NOW);
        assert_eq!(resolved(&paths).unwrap().as_deref(), Some(OTHER));
        managed(&manage(select, "work"), &paths, NOW);
        assert_eq!(resolved(&paths).unwrap().as_deref(), Some(PLANTED));
        let listed = managed(&accounts(), &paths, NOW);
        assert_eq!(marked(&listed), 1, "{}", listed.printed);
        assert!(!listed.all().contains(PLANTED) && !listed.all().contains(OTHER));
        let missing = managed(&manage(select, "nobody"), &paths, NOW);
        assert!(
            missing.error.is_some(),
            "selecting an unknown account fails"
        );
    }

    #[test]
    fn rotate_replaces_the_secret_and_the_old_key_no_longer_resolves() {
        let home = Home::new("rotate");
        let paths = home.paths();
        keyed(
            &register("default", None),
            &paths,
            NOW,
            &no_env,
            &format!("{PLANTED}\n"),
        );
        assert_eq!(resolved(&paths).unwrap().as_deref(), Some(PLANTED));
        let ran = keyed(
            &rotate("default"),
            &paths,
            NOW,
            &no_env,
            &format!("{OTHER}\n"),
        );
        assert!(
            ran.printed.starts_with("rotated openai/default fp-"),
            "{}",
            ran.all()
        );
        assert_eq!(resolved(&paths).unwrap().as_deref(), Some(OTHER));
        let stored = credentials::load_credentials(&paths).unwrap();
        assert!(
            stored.values().all(|v| v.as_str() != PLANTED),
            "old key is gone"
        );
        assert!(!ran.all().contains(PLANTED) && !ran.all().contains(OTHER));
        let again = keyed(
            &rotate("default"),
            &paths,
            NOW,
            &no_env,
            &format!("{OTHER}\n"),
        );
        assert!(again.error.is_some(), "rotating to the same key is refused");
    }

    #[test]
    fn revoke_is_reported_by_status_and_other_providers_still_list() {
        let home = Home::new("revoke");
        let paths = home.paths();
        keyed(
            &register("default", None),
            &paths,
            NOW,
            &no_env,
            &format!("{PLANTED}\n"),
        );
        let ran = managed(&manage(revoke, "default"), &paths, NOW);
        assert_eq!(ran.printed, "revoked openai/default\n");
        let listed = managed(&accounts(), &paths, NOW);
        assert!(listed.printed.contains("Revoked"), "{}", listed.printed);

        let mut out = Vec::new();
        run_status(&BTreeMap::new(), &paths, &no_env, &mut out).unwrap();
        let status = String::from_utf8(out).unwrap();
        assert!(
            status.contains("openai: unavailable (credential is revoked)"),
            "{status}"
        );
        assert!(status.contains("groq: none"), "{status}");
        assert!(
            status.lines().count() > 1 && !status.contains(PLANTED),
            "{status}"
        );
    }

    #[test]
    fn an_expired_account_is_listed_expired_and_refused_on_resolution() {
        let home = Home::new("expired");
        let paths = home.paths();
        // Registered at time 0 with expiry 1: long past by the real clock the resolver reads.
        let ran = keyed(
            &register("default", Some(1)),
            &paths,
            0,
            &no_env,
            &format!("{PLANTED}\n"),
        );
        assert!(ran.error.is_none(), "{}", ran.all());
        let listed = managed(&accounts(), &paths, NOW);
        assert!(listed.printed.contains("Expired"), "{}", listed.printed);
        let err = resolved(&paths).unwrap_err().to_string();
        assert!(err.contains("expired") && !err.contains(PLANTED), "{err}");
        let past = keyed(
            &register("late", Some(5)),
            &paths,
            NOW,
            &no_env,
            &format!("{OTHER}\n"),
        );
        assert!(past.error.is_some(), "an expiry already passed is refused");
    }

    #[test]
    fn the_planted_key_never_appears_in_output_or_errors_on_any_path() {
        let home = Home::new("redact");
        let paths = home.paths();
        let line = format!("{PLANTED}\n");
        let mut runs = vec![
            keyed(&register("work", None), &paths, NOW, &no_env, &line),
            managed(&accounts(), &paths, NOW),
            // Duplicate key under another account name.
            keyed(&register("other", None), &paths, NOW, &no_env, &line),
            // Same account twice.
            keyed(
                &register("work", None),
                &paths,
                NOW,
                &no_env,
                &format!("{OTHER}\n"),
            ),
            // Rotate an account that does not exist.
            keyed(&rotate("ghost"), &paths, NOW, &no_env, &line),
            // Malformed key that embeds the planted one.
            keyed(
                &register("bad", None),
                &paths,
                NOW,
                &no_env,
                &format!("{PLANTED} two\n"),
            ),
            // Expiry in the past.
            keyed(&register("late", Some(5)), &paths, NOW, &no_env, &line),
            // Missing variable and a terminal refusing to read.
            keyed(
                &AuthCommand::Register {
                    provider: "openai".into(),
                    account: "env".into(),
                    from_env: Some("AUTHCMD_UNSET_VAR".into()),
                    expires_at: None,
                },
                &paths,
                NOW,
                &no_env,
                &line,
            ),
            managed(&manage(revoke, "ghost"), &paths, NOW),
            managed(&manage(revoke, "work"), &paths, NOW),
            managed(&accounts(), &paths, NOW),
        ];
        let mut tty = Vec::new();
        let refused = run_key_account(
            &register("tty", None),
            &paths,
            TerminalCaps {
                stdin_tty: true,
                ..PIPED
            },
            NOW,
            (&no_env, line.as_bytes()),
            &mut tty,
        );
        runs.push(Ran {
            printed: String::from_utf8(tty).unwrap(),
            error: refused.err().map(|e| format!("{e} / {e:?}")),
        });
        let mut status = Vec::new();
        run_status(&BTreeMap::new(), &paths, &no_env, &mut status).unwrap();
        runs.push(Ran {
            printed: String::from_utf8(status).unwrap(),
            error: None,
        });
        let failures = runs.iter().filter(|r| r.error.is_some()).count();
        assert_eq!(failures, 8, "every failure path ran");
        for ran in &runs {
            assert!(!ran.all().contains(PLANTED), "{}", ran.all());
            assert!(!ran.all().contains(OTHER), "{}", ran.all());
        }
    }

    /// A cache entry made with `key`, as a connected provider leaves behind.
    fn seed_cache(paths: &AppPaths, key: &str) -> crate::catalog::cache::CacheKey {
        let target = crate::catalog::Target {
            provider: "openai".into(),
            base_url: "https://api.openai.com/v1".into(),
            key: Some(SecretString::new(key.to_owned())),
        };
        let home = &paths.athena_home;
        let cache_key = scan::cache_key(&scan::fp_key(home), &target);
        let model = crate::catalog::ModelEntry::discovered("m");
        scan::store(home, cache_key.clone(), vec![model]).unwrap();
        cache_key
    }

    fn cached_count(paths: &AppPaths, key: &crate::catalog::cache::CacheKey) -> usize {
        let path = crate::catalog::cache::cache_path(&paths.athena_home);
        crate::catalog::cache::Cache::load(&path).models(key).len()
    }

    type Act = fn(&AppPaths);

    #[test]
    fn every_command_that_ends_a_credential_purges_its_cached_models() {
        let cases: [(&str, Act); 6] = [
            ("rotate", |p| {
                keyed(
                    &rotate("default"),
                    p,
                    NOW,
                    &no_env,
                    &format!(
                        "{OTHER}
"
                    ),
                );
            }),
            ("revoke", |p| {
                managed(&manage(revoke, "default"), p, NOW);
            }),
            ("expire", |p| {
                let at = AuthCommand::Expire {
                    provider: "openai".into(),
                    account: "default".into(),
                    at: Some(NOW + 5),
                };
                managed(&at, p, NOW);
            }),
            ("remove", |p| {
                let remove = AuthCommand::Remove {
                    provider: "openai".into(),
                    account: "default".into(),
                };
                managed(&remove, p, NOW);
            }),
            ("logout", |p| {
                run_dispatch(&logout("openai"), p, "");
            }),
            ("login", |p| {
                run_dispatch(
                    &login("openai"),
                    p,
                    &format!(
                        "{OTHER}
"
                    ),
                );
            }),
        ];
        for (name, act) in cases {
            let home = Home::new(&format!("purge-{name}"));
            let paths = home.paths();
            let first = keyed(
                &register("default", None),
                &paths,
                NOW,
                &no_env,
                &format!(
                    "{PLANTED}
"
                ),
            );
            assert!(first.error.is_none(), "{}", first.all());
            let old = seed_cache(&paths, PLANTED);
            let unrelated = seed_cache(&paths, "sk-test-UNRELATED-0003");
            assert_eq!(cached_count(&paths, &old), 1, "{name}: seeded");
            act(&paths);
            assert_eq!(
                cached_count(&paths, &old),
                0,
                "{name}: old credential kept its models"
            );
            assert_eq!(
                cached_count(&paths, &unrelated),
                1,
                "{name}: another credential lost its models"
            );
        }
    }

    #[test]
    fn a_failed_command_leaves_the_cache_alone() {
        let home = Home::new("purge-fail");
        let paths = home.paths();
        keyed(
            &register("default", None),
            &paths,
            NOW,
            &no_env,
            &format!(
                "{PLANTED}
"
            ),
        );
        let old = seed_cache(&paths, PLANTED);
        let ran = keyed(
            &rotate("default"),
            &paths,
            NOW,
            &no_env,
            &format!(
                "{PLANTED}
"
            ),
        );
        assert!(ran.error.is_some(), "rotating to the same key is refused");
        assert_eq!(cached_count(&paths, &old), 1);
    }

    #[test]
    fn reads_one_trimmed_line_from_piped_stdin() {
        let k = read_key(None, &no_env, false, &b"sk-abc\r\nsecond\n"[..]).unwrap();
        assert_eq!(k.expose(), "sk-abc");
    }

    #[test]
    fn empty_or_blank_stdin_is_a_usage_error() {
        for input in ["", "\n", "   \r\n"] {
            usage(read_key(None, &no_env, false, input.as_bytes()));
        }
    }

    #[test]
    fn a_terminal_is_refused_with_guidance_and_never_read() {
        let m = usage(read_key(None, &no_env, true, &b"sk-abc\n"[..]));
        assert!(m.contains("stdin") && m.contains("--from-env"), "{m}");
    }

    #[test]
    fn from_env_reads_the_variable_and_names_it_when_missing() {
        let env = |k: &str| (k == "MY_KEY").then(|| "sk-env".to_owned());
        let k = read_key(Some("MY_KEY"), &env, true, &b""[..]).unwrap();
        assert_eq!(k.expose(), "sk-env");
        let m = usage(read_key(Some("NOPE_VAR"), &env, false, &b"sk-abc\n"[..]));
        assert!(m.contains("NOPE_VAR"));
        let empty = |_: &str| Some(String::new());
        usage(read_key(Some("MY_KEY"), &empty, false, &b""[..]));
    }

    const CTL: &str = "sk-test-AUTHCTL-0001";
    const CTL2: &str = "sk-test-AUTHCTL-0002";

    fn login(provider: &str) -> AuthCommand {
        AuthCommand::Login {
            provider: provider.into(),
            from_env: None,
        }
    }

    fn logout(provider: &str) -> AuthCommand {
        AuthCommand::Logout {
            provider: provider.into(),
        }
    }

    fn run_dispatch(action: &AuthCommand, paths: &AppPaths, stdin: &str) -> Ran {
        let mut out = Vec::new();
        let result = dispatch(action, paths, PIPED, (&no_env, stdin.as_bytes()), &mut out);
        Ran {
            printed: String::from_utf8(out).unwrap(),
            error: result.err().map(|e| format!("{e} / {e:?}")),
        }
    }

    fn vault_bytes(home: &Home) -> Option<Vec<u8>> {
        std::fs::read(home.0.join("credentials.vault")).ok()
    }

    fn status_of(paths: &AppPaths) -> String {
        let mut out = Vec::new();
        run_status(&BTreeMap::new(), paths, &no_env, &mut out).unwrap();
        String::from_utf8(out).unwrap()
    }

    #[test]
    fn login_rejects_malformed_keys_with_a_typed_error_and_stores_nothing() {
        let home = Home::new("login-bad");
        let paths = home.paths();
        for bad in [
            "",
            "   \n",
            "sk-test-AUTHCTL-0001 two",
            "tab\there",
            "ctl\u{7}x",
        ] {
            let mut out = Vec::new();
            let result = dispatch(
                &login("openai"),
                &paths,
                PIPED,
                (&no_env, format!("{bad}\n").as_bytes()),
                &mut out,
            );
            let err = result.expect_err("a malformed key is refused");
            let text = format!("{err} / {err:?}");
            assert!(matches!(err, AppError::Usage(_)), "{text}");
            assert!(!text.contains(CTL) && !text.contains("two"), "{text}");
            assert!(out.is_empty(), "nothing printed on refusal");
        }
        assert_eq!(vault_bytes(&home), None, "refusals created no vault");
        run_dispatch(&login("openai"), &paths, &format!("{CTL}\n"));
        let before = vault_bytes(&home);
        assert!(before.is_some());
        let again = run_dispatch(&login("openai"), &paths, "bad key\n");
        assert!(again.error.is_some() && !again.all().contains(CTL));
        assert_eq!(
            vault_bytes(&home),
            before,
            "a refused login leaves the vault unchanged"
        );
    }

    fn env_only(var: &str) -> Option<String> {
        (var == "OPENAI_API_KEY").then(|| PLANTED.to_owned())
    }

    #[test]
    fn status_names_a_selected_subscription_as_the_active_source_over_an_env_key() {
        let home = Home::new("status-sub");
        let paths = home.paths();
        let (provider, account) = (
            AuthProviderId::new("openai").unwrap(),
            AccountId::new("work").unwrap(),
        );
        let mut out = Vec::new();
        run_status(&BTreeMap::new(), &paths, &env_only, &mut out).unwrap();
        let before = String::from_utf8(out).unwrap();
        assert!(
            before.contains(
                "openai: env: OPENAI_API_KEY
"
            ),
            "{before}"
        );
        let ent = crate::auth::tests_subscription::entitlement();
        credentials::subscription::save_entitlement(&paths, (&provider, &account), &ent).unwrap();
        let mut out = Vec::new();
        run_status(&BTreeMap::new(), &paths, &env_only, &mut out).unwrap();
        let after = String::from_utf8(out).unwrap();
        let line = after.lines().find(|l| l.starts_with("openai:")).unwrap();
        assert_eq!(line, "openai: subscription (shadows env: OPENAI_API_KEY)");
        assert!(!after.contains(PLANTED), "{after}");
        let mut out = Vec::new();
        run_status(&BTreeMap::new(), &paths, &no_env, &mut out).unwrap();
        let bare = String::from_utf8(out).unwrap();
        assert!(
            bare.contains(
                "openai: subscription
"
            ),
            "{bare}"
        );
        assert!(bare.contains("groq: none"), "{bare}");
    }

    #[test]
    fn status_shows_the_active_method_the_policy_and_blocked_types_never_a_secret() {
        use crate::auth::policy::AuthMode;
        const SECRET: &str = "CHUNK11-SECRET-0001";
        let home = Home::new("status-policy");
        let paths = home.paths();
        let provider = AuthProviderId::new("openai").unwrap();
        let ent = crate::auth::tests_subscription::entitlement();
        let ids = (&provider, &AccountId::default());
        credentials::subscription::save_entitlement(&paths, ids, &ent).unwrap();
        let secret_env = |var: &str| (var == "OPENAI_API_KEY").then(|| SECRET.to_owned());
        let status = |paths: &AppPaths| {
            let mut out = Vec::new();
            run_status(&BTreeMap::new(), paths, &secret_env, &mut out).unwrap();
            String::from_utf8(out).unwrap()
        };
        let set = |mode: &AuthMode| credentials::policy::set(&paths, "openai", mode).unwrap();
        set(&AuthMode::ApiKeyOnly);
        let shown = status(&paths);
        let want =
            "openai: env: OPENAI_API_KEY\n  policy: api_key_only; not used: cli_subscription\n";
        assert!(shown.contains(want), "{shown}");
        // A stored credential the policy does not allow is named, never used.
        set(&AuthMode::OAuthOnly);
        let shown = status(&paths);
        assert!(
            shown.contains("openai: unavailable (auth policy `oauth_only`"),
            "{shown}"
        );
        assert!(shown.contains("cli_subscription"), "{shown}");
        set(&AuthMode::AnyConfigured);
        let shown = status(&paths);
        assert!(
            shown.contains("openai: subscription (shadows env: OPENAI_API_KEY)"),
            "{shown}"
        );
        assert!(
            shown.contains("policy: any_configured; not used: api_key"),
            "{shown}"
        );
        credentials::subscription::revoke_entitlement(&paths, &provider, &AccountId::default())
            .unwrap();
        let shown = status(&paths);
        assert!(
            shown.contains("openai: unavailable (credential is revoked)"),
            "{shown}"
        );
        assert!(
            shown.contains("athena auth subscription connect openai"),
            "{shown}"
        );
        assert!(!shown.contains(SECRET), "{shown}");
    }

    #[test]
    fn login_stores_a_valid_key_and_status_reports_it() {
        let home = Home::new("login-ok");
        let paths = home.paths();
        let ran = run_dispatch(&login("openai"), &paths, &format!("{CTL}\n"));
        assert_eq!(ran.printed, "saved credential for openai\n");
        assert!(ran.error.is_none() && !ran.all().contains(CTL));
        assert_eq!(resolved(&paths).unwrap().as_deref(), Some(CTL));
        let status = status_of(&paths);
        assert!(
            status.contains("openai: stored") && !status.contains(CTL),
            "{status}"
        );
        // Negative: with no key on stdin the stored key is not disturbed.
        let empty = run_dispatch(&login("openai"), &paths, "");
        assert!(empty.error.is_some());
        assert_eq!(resolved(&paths).unwrap().as_deref(), Some(CTL));
    }

    #[test]
    fn login_over_a_revoked_default_key_clears_the_revocation_and_says_so() {
        let home = Home::new("login-revoked");
        let paths = home.paths();
        let first = run_dispatch(&login("openai"), &paths, &format!("{CTL}\n"));
        assert_eq!(
            first.printed, "saved credential for openai\n",
            "no note on a first login"
        );
        managed(&manage(revoke, "default"), &paths, NOW);
        assert!(resolved(&paths).is_err(), "revoked key is refused");
        let ran = run_dispatch(&login("openai"), &paths, &format!("{CTL2}\n"));
        assert_eq!(
            ran.printed,
            "saved credential for openai (replaced a revoked key)\n"
        );
        assert_eq!(resolved(&paths).unwrap().as_deref(), Some(CTL2));
        assert!(!ran.all().contains(CTL) && !ran.all().contains(CTL2));
    }

    #[test]
    fn logout_removes_the_default_key_only_and_reports_absence() {
        let home = Home::new("logout");
        let paths = home.paths();
        let absent = run_dispatch(&logout("openai"), &paths, "");
        assert_eq!(absent.printed, "no stored credential for openai\n");
        assert!(absent.error.is_none());
        assert_eq!(
            vault_bytes(&home),
            None,
            "logout of nothing creates nothing"
        );

        run_dispatch(&login("openai"), &paths, &format!("{CTL}\n"));
        keyed(
            &register("work", None),
            &paths,
            NOW,
            &no_env,
            &format!("{CTL2}\n"),
        );
        let ran = run_dispatch(&logout("openai"), &paths, "");
        assert_eq!(ran.printed, "removed stored credential for openai\n");
        assert_eq!(resolved(&paths).unwrap(), None, "default is gone");
        let status = status_of(&paths);
        assert!(status.contains("openai: none"), "{status}");
        // The named account is untouched: once selected it still resolves.
        managed(&manage(select, "work"), &paths, NOW);
        assert_eq!(resolved(&paths).unwrap().as_deref(), Some(CTL2));
        let again = run_dispatch(&logout("openai"), &paths, "");
        assert_eq!(again.printed, "no stored credential for openai\n");
        assert_eq!(resolved(&paths).unwrap().as_deref(), Some(CTL2));
    }

    #[test]
    fn the_dispatcher_refuses_malformed_provider_ids_without_echoing_them() {
        let home = Home::new("dispatch-bad");
        let paths = home.paths();
        run_dispatch(&login("openai"), &paths, &format!("{CTL}\n"));
        let before = vault_bytes(&home);
        for bad in ["bad/id", "Bad Id!", "", "x:y", "../etc"] {
            for action in [login(bad), logout(bad)] {
                let mut out = Vec::new();
                let err = dispatch(
                    &action,
                    &paths,
                    PIPED,
                    (&no_env, format!("{CTL2}\n").as_bytes()),
                    &mut out,
                )
                .expect_err("a malformed provider id is refused");
                let text = format!("{err} / {err:?}");
                assert!(matches!(err, AppError::Usage(_)), "{text}");
                assert!(
                    !text.contains(CTL2)
                        && !text.contains(CTL)
                        && (bad.is_empty() || !text.contains(bad)),
                    "{text}"
                );
                assert!(out.is_empty());
            }
        }
        assert_eq!(
            vault_bytes(&home),
            before,
            "refusals leave the vault unchanged"
        );
    }

    #[test]
    fn the_dispatcher_routes_account_commands_and_a_terminal_is_refused_for_login() {
        let home = Home::new("dispatch-route");
        let paths = home.paths();
        let ran = run_dispatch(&register("work", None), &paths, &format!("{CTL}\n"));
        assert!(
            ran.printed.starts_with("registered openai/work fp-"),
            "{}",
            ran.all()
        );
        let mut out = Vec::new();
        let tty = TerminalCaps {
            stdin_tty: true,
            ..PIPED
        };
        let err = dispatch(
            &login("openai"),
            &paths,
            tty,
            (&no_env, format!("{CTL2}\n").as_bytes()),
            &mut out,
        )
        .expect_err("a terminal is refused");
        assert!(matches!(err, AppError::Usage(_)) && !format!("{err:?}").contains(CTL2));
        assert_eq!(
            resolved(&paths).unwrap(),
            None,
            "the refused login stored nothing"
        );
    }
}
