//! `athena auth oauth`: login, refresh, revoke, list and remove for OAuth 2.0 accounts. Prints
//! fingerprints and status only, never a token, code or verifier.

use std::io::Write;
use std::time::Duration;

use super::auth::fingerprint_key;
use crate::auth::oauth::{
    fresh_access_token, login_oauth_device, login_oauth_session, reauthorize_oauth_device,
    reauthorize_oauth_session, remove_oauth_session, revoke_oauth_session, Ctx, OAuthClient,
    RemoteRevocation,
};
use crate::auth::{AccountId, AuthProviderId, AuthStatus};
use crate::cancel::{self, CancelFlag};
use crate::cli::OauthCommand;
use crate::config::AppPaths;
use crate::credentials::{self, oauth::list_sessions};
use crate::error::AppError;
use crate::provider::Agents;

const HTTP_TIMEOUT_SECS: u64 = 30;
const LOGIN_TIMEOUT: Duration = Duration::from_secs(300);

pub fn run(action: &OauthCommand, paths: &AppPaths, out: &mut impl Write) -> Result<(), AppError> {
    let agents = Agents::new(HTTP_TIMEOUT_SECS);
    let fp = fingerprint_key(paths);
    let cancel = CancelFlag::new();
    cancel::install(&cancel);
    let ctx = Ctx {
        agents: &agents,
        paths,
        fp: &fp,
        cancel: &cancel,
    };
    match action {
        OauthCommand::Login { .. } => login(&ctx, action, out)?,
        OauthCommand::Refresh { provider, account } => {
            let (p, a) = (AuthProviderId::new(provider)?, AccountId::new(account)?);
            let token = fresh_access_token(&ctx, &p, &a, credentials::unix_now()?)?;
            writeln!(out, "{p}/{a} is valid {}", fp.display(&token))?;
        }
        OauthCommand::Revoke { provider, account } => {
            let (p, a) = (AuthProviderId::new(provider)?, AccountId::new(account)?);
            let note = remote_note(revoke_oauth_session(&ctx, &p, &a)?, "revoked");
            writeln!(out, "{p}/{a} {note}")?;
        }
        OauthCommand::List => list(paths, out)?,
        OauthCommand::Remove { provider, account } => {
            let (p, a) = (AuthProviderId::new(provider)?, AccountId::new(account)?);
            let note = remote_note(remove_oauth_session(&ctx, &p, &a)?, "removed");
            writeln!(out, "{p}/{a} {note}")?;
        }
    }
    Ok(())
}

fn remote_note(remote: RemoteRevocation, done: &str) -> String {
    match remote {
        RemoteRevocation::Done => format!("{done} at the provider and locally"),
        RemoteRevocation::Skipped => format!("{done} locally (no revocation endpoint)"),
        RemoteRevocation::Failed => format!("{done} locally; the provider could not be reached"),
    }
}

fn login(ctx: &Ctx, action: &OauthCommand, out: &mut impl Write) -> Result<(), AppError> {
    let OauthCommand::Login {
        provider,
        account,
        authorization_endpoint,
        token_endpoint,
        client_id,
        revocation_endpoint,
        issuer,
        require_iss,
        scopes,
        reauthorize,
        device,
        device_endpoint,
    } = action
    else {
        return Ok(());
    };
    let client = OAuthClient {
        provider: AuthProviderId::new(provider)?,
        authorization_endpoint: authorization_endpoint.clone().unwrap_or_default(),
        token_endpoint: token_endpoint.clone(),
        revocation_endpoint: revocation_endpoint.clone(),
        client_id: client_id.clone(),
        scopes: scopes.clone(),
        issuer: issuer.clone(),
        require_iss: *require_iss,
    };
    let account = AccountId::new(account)?;
    let cred = match (device, device_endpoint) {
        (true, Some(device_url)) => {
            let device_login = if *reauthorize {
                reauthorize_oauth_device
            } else {
                login_oauth_device
            };
            let io = (
                device_url.as_str(),
                &mut *out as &mut dyn Write,
                &mut std::thread::sleep as &mut dyn FnMut(Duration),
            );
            device_login(ctx, &client, &account, io)?
        }
        _ => {
            let mut announce = |url: &str| {
                writeln!(
                    out,
                    "open this URL in your browser to continue:
{url}"
                )?;
                out.flush().map_err(AppError::from)
            };
            let browser_login = if *reauthorize {
                reauthorize_oauth_session
            } else {
                login_oauth_session
            };
            browser_login(ctx, &client, &account, LOGIN_TIMEOUT, &mut announce)?
        }
    };
    writeln!(out, "logged in {cred}")?;
    Ok(())
}

fn list(paths: &AppPaths, out: &mut impl Write) -> Result<(), AppError> {
    let now = credentials::unix_now()?;
    for s in list_sessions(paths)? {
        let status = match s.record.metadata.status(now) {
            AuthStatus::Revoked => "revoked",
            AuthStatus::Expired => "expired",
            AuthStatus::Unverified => "active",
        };
        let expires = s
            .record
            .metadata
            .expires_at
            .map_or_else(|| "never".to_owned(), |t| t.to_string());
        writeln!(
            out,
            "{}/{} status={status} expires={expires} refresh={} fingerprint={}",
            s.provider,
            s.account,
            if s.has_refresh_token { "yes" } else { "no" },
            s.record.metadata.fingerprint
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU32, Ordering};

    use super::*;
    use crate::auth::oauth::mock::{form_value, Mock, Reply};
    use crate::catalog::cache::{cache_path, Cache};
    use crate::catalog::{scan, ModelEntry, Target};
    use crate::config::SecretString;
    use crate::credentials::oauth::{load_session, save_session, OAuthRecord, SaveMode};

    const AT: &str = "tok-test-OAUTHCLI-0001";
    const RT: &str = "rtok-test-OAUTHCLI-0001";
    const NEW_AT: &str = "tok-test-OAUTHCLI-0002";
    const NEW_RT: &str = "rtok-test-OAUTHCLI-0002";
    const DEVICE_CODE: &str = "dev-test-OAUTHCLI-0001";
    const DEVICE_URN: &str = "urn:ietf:params:oauth:grant-type:device_code";
    static COUNTER: AtomicU32 = AtomicU32::new(0);

    struct Home(PathBuf);

    impl Home {
        fn new() -> Self {
            let n = COUNTER.fetch_add(1, Ordering::SeqCst);
            Self(std::env::temp_dir().join(format!("athena-oauthcli-{}-{n}", std::process::id())))
        }

        fn paths(&self) -> AppPaths {
            let home = self.0.to_str().unwrap().to_owned();
            AppPaths::from_lookup(
                &move |k| (k == "ATHENA_HOME").then(|| home.clone()),
                Path::new("."),
            )
            .unwrap()
        }
    }

    impl Drop for Home {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn ids() -> (AuthProviderId, AccountId) {
        (
            AuthProviderId::new("mockidp").unwrap(),
            AccountId::default(),
        )
    }

    fn seed(paths: &AppPaths, revocation: Option<String>, refresh: bool) {
        let (p, a) = ids();
        let tokens = crate::auth::oauth::TokenSet {
            access_token: zeroize::Zeroizing::new(AT.into()),
            refresh_token: refresh.then(|| zeroize::Zeroizing::new(RT.into())),
            expires_at: Some(4_000_000_000),
            scopes: vec![],
        };
        let record = OAuthRecord {
            metadata: crate::auth::TokenMetadata {
                fingerprint: "fp-cli-test".into(),
                created_at: 1,
                rotated_at: None,
                expires_at: Some(4_000_000_000),
                revoked: false,
            },
            scopes: vec![],
            client_id: "client-1".into(),
            token_endpoint: "http://127.0.0.1:9/token".into(),
            revocation_endpoint: revocation,
        };
        save_session(paths, (&p, &a), &tokens, &record, SaveMode::New).unwrap();
    }

    fn run_cmd(paths: &AppPaths, action: &OauthCommand) -> (Result<(), AppError>, String) {
        let mut out = Vec::new();
        let result = run(action, paths, &mut out);
        (result, String::from_utf8(out).unwrap())
    }

    fn device_login(base: &str, device_url: &str, reauthorize: bool) -> OauthCommand {
        OauthCommand::Login {
            provider: "mockidp".into(),
            account: AccountId::default().to_string(),
            authorization_endpoint: None,
            token_endpoint: format!("{base}/token"),
            client_id: "client-1".into(),
            revocation_endpoint: None,
            issuer: None,
            require_iss: false,
            scopes: vec![],
            reauthorize,
            device: true,
            device_endpoint: Some(device_url.into()),
        }
    }

    fn device_idp(token_status: u16, token_body: String) -> Mock {
        let device = format!(
            r#"{{"device_code":"{DEVICE_CODE}","user_code":"ABCD-1234","verification_uri":"https://idp.example/activate","interval":1}}"#
        );
        Mock::start(
            move |r| match (r.path.as_str(), form_value(&r.body, "grant_type")) {
                ("/device", _) => Reply::json(200, &device),
                ("/token", Some(g)) if g == DEVICE_URN => Reply::json(token_status, &token_body),
                _ => Reply::json(404, "{}"),
            },
        )
    }

    fn token_json(at: &str, rt: &str) -> String {
        format!(
            r#"{{"access_token":"{at}","refresh_token":"{rt}","expires_in":3600,"scope":"read"}}"#
        )
    }

    fn assert_no_secret(text: &str) {
        for secret in [AT, RT, NEW_AT, NEW_RT, DEVICE_CODE] {
            assert!(!text.contains(secret), "{text}");
        }
    }

    fn vault_bytes(home: &Home) -> Vec<u8> {
        std::fs::read(home.0.join("credentials.vault")).unwrap_or_default()
    }

    fn cache_target() -> Target {
        Target {
            provider: "mockidp".into(),
            base_url: "http://127.0.0.1:9/v1".into(),
            key: Some(SecretString::new(AT.to_owned())),
        }
    }

    fn seed_cache(paths: &AppPaths) -> crate::catalog::cache::CacheKey {
        let home = &paths.athena_home;
        let key = scan::cache_key(&scan::fp_key(home), &cache_target());
        scan::store(home, key.clone(), vec![ModelEntry::discovered("m")]).unwrap();
        key
    }

    fn cached(paths: &AppPaths, key: &crate::catalog::cache::CacheKey) -> usize {
        Cache::load(&cache_path(&paths.athena_home))
            .models(key)
            .len()
    }

    #[test]
    fn device_login_stores_both_tokens_and_prints_no_secret() {
        let (home, mock) = (Home::new(), device_idp(200, token_json(NEW_AT, NEW_RT)));
        let paths = home.paths();
        let (result, out) = run_cmd(
            &paths,
            &device_login(&mock.base, &format!("{}/device", mock.base), false),
        );
        result.unwrap();
        let (p, a) = ids();
        let stored = load_session(&paths, &p, &a).unwrap().unwrap();
        assert_eq!(
            stored.access_token.as_deref().map(String::as_str),
            Some(NEW_AT)
        );
        assert_eq!(
            stored.refresh_token.as_deref().map(String::as_str),
            Some(NEW_RT)
        );
        assert!(out.contains("ABCD-1234"));
        assert_no_secret(&out);
    }

    #[test]
    fn device_reauthorize_replaces_both_tokens_and_clears_revoked() {
        let (home, mock) = (Home::new(), device_idp(200, token_json(NEW_AT, NEW_RT)));
        let paths = home.paths();
        seed(&paths, None, true);
        let (p, a) = ids();
        let revoke = OauthCommand::Revoke {
            provider: "mockidp".into(),
            account: a.to_string(),
        };
        run_cmd(&paths, &revoke).0.unwrap();
        let cmd = device_login(&mock.base, &format!("{}/device", mock.base), true);
        let (result, out) = run_cmd(&paths, &cmd);
        result.unwrap();
        let stored = load_session(&paths, &p, &a).unwrap().unwrap();
        assert!(!stored.record.metadata.revoked);
        assert_eq!(
            stored.access_token.as_deref().map(String::as_str),
            Some(NEW_AT)
        );
        assert_eq!(
            stored.refresh_token.as_deref().map(String::as_str),
            Some(NEW_RT)
        );
        assert_no_secret(&out);
    }

    #[test]
    fn a_refused_device_reauthorize_keeps_the_old_tokens() {
        let (home, mock) = (
            Home::new(),
            device_idp(400, r#"{"error":"access_denied"}"#.into()),
        );
        let paths = home.paths();
        seed(&paths, None, true);
        let cmd = device_login(&mock.base, &format!("{}/device", mock.base), true);
        let (result, out) = run_cmd(&paths, &cmd);
        let err = result.unwrap_err();
        assert_no_secret(&format!("{out} {err} {err:?}"));
        let (p, a) = ids();
        let stored = load_session(&paths, &p, &a).unwrap().unwrap();
        assert_eq!(stored.access_token.as_deref().map(String::as_str), Some(AT));
        assert_eq!(
            stored.refresh_token.as_deref().map(String::as_str),
            Some(RT)
        );
    }

    #[test]
    fn a_dashboard_or_private_device_endpoint_is_refused_with_zero_requests() {
        let (home, mock) = (Home::new(), device_idp(200, token_json(NEW_AT, NEW_RT)));
        let paths = home.paths();
        for url in [
            "https://api.example.test/settings",
            "http://10.0.0.5/device",
        ] {
            let (result, out) = run_cmd(&paths, &device_login(&mock.base, url, false));
            assert!(matches!(result, Err(AppError::Config(_))));
            assert!(out.is_empty());
        }
        assert!(mock.hits().is_empty());
        assert!(load_session(&paths, &ids().0, &ids().1).unwrap().is_none());
    }

    fn list_cmd() -> OauthCommand {
        OauthCommand::List
    }

    fn remove_cmd() -> OauthCommand {
        OauthCommand::Remove {
            provider: "mockidp".into(),
            account: AccountId::default().to_string(),
        }
    }

    #[test]
    fn list_of_an_empty_vault_prints_nothing_and_succeeds() {
        let home = Home::new();
        let (result, out) = run_cmd(&home.paths(), &list_cmd());
        result.unwrap();
        assert!(out.is_empty());
    }

    #[test]
    fn list_prints_one_line_per_session_and_never_a_token() {
        let home = Home::new();
        let paths = home.paths();
        seed(&paths, None, true);
        let (result, out) = run_cmd(&paths, &list_cmd());
        result.unwrap();
        assert_eq!(out.lines().count(), 1, "{out}");
        for want in [
            "mockidp",
            "active",
            "4000000000",
            "refresh=yes",
            "fp-cli-test",
        ] {
            assert!(out.contains(want), "{want} missing from {out}");
        }
        assert_no_secret(&out);
        let (p, a) = ids();
        run_cmd(
            &paths,
            &OauthCommand::Revoke {
                provider: p.to_string(),
                account: a.to_string(),
            },
        )
        .0
        .unwrap();
        let (_, out) = run_cmd(&paths, &list_cmd());
        assert!(
            out.contains("revoked") && out.contains("refresh=no"),
            "{out}"
        );
    }

    #[test]
    fn remove_of_an_unknown_session_fails_and_leaves_the_vault_unchanged() {
        let home = Home::new();
        let paths = home.paths();
        seed(&paths, None, true);
        let before = vault_bytes(&home);
        let other = OauthCommand::Remove {
            provider: "other".into(),
            account: AccountId::default().to_string(),
        };
        let err = run_cmd(&paths, &other).0.unwrap_err();
        assert_no_secret(&format!("{err} {err:?}"));
        assert_eq!(vault_bytes(&home), before);
    }

    #[test]
    fn remove_deletes_the_session_and_purges_its_cached_models() {
        let home = Home::new();
        let paths = home.paths();
        seed(&paths, None, true);
        let key = seed_cache(&paths);
        assert_eq!(cached(&paths, &key), 1);
        let (result, out) = run_cmd(&paths, &remove_cmd());
        result.unwrap();
        assert_no_secret(&out);
        assert!(load_session(&paths, &ids().0, &ids().1).unwrap().is_none());
        assert_eq!(cached(&paths, &key), 0);
        let (_, listing) = run_cmd(&paths, &list_cmd());
        assert!(listing.is_empty());
    }

    #[test]
    fn remove_sends_the_revocation_request_only_when_an_endpoint_is_configured() {
        let mock = Mock::start(|_| Reply::json(200, ""));
        let home = Home::new();
        let paths = home.paths();
        seed(&paths, None, true);
        run_cmd(&paths, &remove_cmd()).0.unwrap();
        assert!(mock.hits().is_empty());
        seed(&paths, Some(format!("{}/revoke", mock.base)), true);
        let (result, out) = run_cmd(&paths, &remove_cmd());
        result.unwrap();
        assert_no_secret(&out);
        let hits = mock.hits();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].path, "/revoke");
        assert_eq!(form_value(&hits[0].body, "token").as_deref(), Some(RT));
        assert!(load_session(&paths, &ids().0, &ids().1).unwrap().is_none());
    }
}
