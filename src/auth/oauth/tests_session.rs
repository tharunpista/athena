use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};
use std::time::Duration;

use super::mock::{form_value, Mock, Reply};
use super::tests::client;
use super::*;
use crate::auth::{AccountId, AuthProviderId, CredentialRef, TokenMetadata};
use crate::cancel::CancelFlag;
use crate::config::AppPaths;
use crate::credentials::oauth::{load_session, save_session, OAuthRecord, SaveMode};
use crate::credentials::unix_now;
use crate::error::AppError;
use crate::provider::Agents;
use crate::scanner::FingerprintKey;

pub(super) const AT1: &str = "tok-test-OAUTH-0001";
pub(super) const RT1: &str = "rtok-test-OAUTH-0001";
pub(super) const AT2: &str = "tok-test-OAUTH-0002";
pub(super) const RT2: &str = "rtok-test-OAUTH-0002";
static COUNTER: AtomicU32 = AtomicU32::new(0);

pub(super) struct Home(pub(super) PathBuf);

impl Home {
    pub(super) fn new() -> Self {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        Self(std::env::temp_dir().join(format!("athena-oauth-{}-{n}", std::process::id())))
    }

    pub(super) fn paths(&self) -> AppPaths {
        paths_at(&self.0)
    }
}

pub(super) fn paths_at(dir: &Path) -> AppPaths {
    let home = dir.to_str().unwrap().to_owned();
    AppPaths::from_lookup(
        &move |k| (k == "ATHENA_HOME").then(|| home.clone()),
        Path::new("."),
    )
    .unwrap()
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

pub(super) fn ids() -> (AuthProviderId, AccountId) {
    (
        AuthProviderId::new("mockidp").unwrap(),
        AccountId::default(),
    )
}

pub(super) fn token_json(at: &str, rt: Option<&str>) -> String {
    let rt = rt.map_or(String::new(), |r| format!(r#""refresh_token":"{r}","#));
    format!(
        r#"{{"access_token":"{at}",{rt}"expires_in":3600,"token_type":"Bearer","scope":"read"}}"#
    )
}

pub(super) fn seed(paths: &AppPaths, base: &str, expires_at: u64, rt: Option<&str>) {
    let (p, a) = ids();
    let c = client(base);
    let tokens = TokenSet {
        access_token: Zeroizing::new(AT1.into()),
        refresh_token: rt.map(|r| Zeroizing::new(r.into())),
        expires_at: Some(expires_at),
        scopes: vec![],
    };
    let record = OAuthRecord {
        metadata: TokenMetadata {
            fingerprint: "fp-unkeyed".into(),
            created_at: 1,
            rotated_at: None,
            expires_at: Some(expires_at),
            revoked: false,
        },
        scopes: vec!["read".into()],
        client_id: c.client_id,
        token_endpoint: c.token_endpoint,
        revocation_endpoint: c.revocation_endpoint,
    };
    save_session(paths, (&p, &a), &tokens, &record, SaveMode::New).unwrap();
}

pub(super) struct Env {
    pub(super) agents: Agents,
    fp: FingerprintKey,
    cancel: CancelFlag,
}

impl Env {
    pub(super) fn new() -> Self {
        Self {
            agents: Agents::with_timeout(Duration::from_secs(5)),
            fp: FingerprintKey::unkeyed(),
            cancel: CancelFlag::new(),
        }
    }

    pub(super) fn ctx<'a>(&'a self, paths: &'a AppPaths) -> Ctx<'a> {
        Ctx {
            agents: &self.agents,
            paths,
            fp: &self.fp,
            cancel: &self.cancel,
        }
    }
}

pub(super) const OPTS: Duration = Duration::from_secs(10);

/// The browser: follows the authorization URL straight to its redirect_uri with a code.
pub(super) fn browse(url: &str, iss: Option<&str>) -> Result<(), AppError> {
    let query = url.split_once('?').unwrap().1;
    let redirect = form_value(query, "redirect_uri").unwrap();
    let state = form_value(query, "state").unwrap();
    let iss = iss.map_or(String::new(), |i| format!("&iss={i}"));
    let host = redirect
        .trim_start_matches("http://")
        .split('/')
        .next()
        .unwrap()
        .to_owned();
    let request = format!(
        "GET /callback?code=code-test-OAUTH-0001&state={state}{iss} HTTP/1.1\r\nHost: {host}\r\n\r\n"
    );
    std::thread::spawn(move || {
        use std::io::{Read, Write};
        let mut conn = std::net::TcpStream::connect(host).unwrap();
        conn.write_all(request.as_bytes()).unwrap();
        let _ = conn.read_to_string(&mut String::new());
    });
    Ok(())
}

pub(super) fn idp(refresh_status: u16) -> Mock {
    Mock::start(
        move |r| match (r.path.as_str(), form_value(&r.body, "grant_type")) {
            ("/token", Some(g)) if g == "authorization_code" => {
                Reply::json(200, &token_json(AT1, Some(RT1)))
            }
            ("/token", Some(_)) if refresh_status == 200 => {
                Reply::json(200, &token_json(AT2, Some(RT2)))
            }
            ("/token", Some(_)) => Reply::json(
                refresh_status,
                &format!(r#"{{"error":"invalid_grant","error_description":"{RT1} {AT1}"}}"#),
            ),
            ("/revoke", _) => Reply::json(200, ""),
            _ => Reply::json(404, "{}"),
        },
    )
}

fn vault_bytes(home: &Home) -> Vec<u8> {
    std::fs::read(home.0.join("credentials.vault")).unwrap_or_default()
}

fn contains(haystack: &[u8], needle: &str) -> bool {
    haystack
        .windows(needle.len())
        .any(|w| w == needle.as_bytes())
}

#[test]
fn authorization_code_with_pkce_stores_the_tokens_encrypted() {
    let (home, env, mock) = (Home::new(), Env::new(), idp(200));
    let paths = home.paths();
    let mut url = String::new();
    let cred = login_oauth_session(
        &env.ctx(&paths),
        &client(&mock.base),
        &AccountId::default(),
        OPTS,
        &mut |u| {
            url = u.to_owned();
            browse(u, None)
        },
    )
    .unwrap();
    let hits = mock.hits();
    assert_eq!(hits.len(), 1);
    let form = &hits[0].body;
    let query = url.split_once('?').unwrap().1;
    assert_eq!(
        form_value(form, "grant_type").as_deref(),
        Some("authorization_code")
    );
    assert_eq!(
        form_value(form, "code").as_deref(),
        Some("code-test-OAUTH-0001")
    );
    assert_eq!(form_value(form, "client_id").as_deref(), Some("client-1"));
    assert_eq!(
        form_value(form, "redirect_uri"),
        form_value(query, "redirect_uri")
    );
    let verifier = form_value(form, "code_verifier").unwrap();
    assert_eq!(
        super::pkce::challenge_for(&verifier),
        form_value(query, "code_challenge").unwrap()
    );
    let (p, a) = ids();
    let stored = load_session(&paths, &p, &a).unwrap().unwrap();
    assert_eq!(
        stored.access_token.as_deref().map(String::as_str),
        Some(AT1)
    );
    assert_eq!(
        stored.refresh_token.as_deref().map(String::as_str),
        Some(RT1)
    );
    assert!(stored.record.metadata.expires_at.unwrap() > unix_now().unwrap() + 3000);
    assert_eq!(stored.record.scopes, ["read"]);
    let raw = vault_bytes(&home);
    assert!(!raw.is_empty());
    for secret in [AT1, RT1, "code-test-OAUTH-0001", verifier.as_str()] {
        assert!(!contains(&raw, secret), "{secret}");
    }
    let shown = format!("{cred} {cred:?} {stored:?}");
    assert!(shown.contains("oauth2") || shown.contains("mockidp"));
    assert!(!cred.to_string().contains(AT1));
}

#[test]
fn a_mismatched_issuer_stops_the_login_before_the_token_request() {
    let (home, env, mock) = (Home::new(), Env::new(), idp(200));
    let paths = home.paths();
    let err = login_oauth_session(
        &env.ctx(&paths),
        &client(&mock.base),
        &AccountId::default(),
        OPTS,
        &mut |u| browse(u, Some("https://evil.test")),
    )
    .unwrap_err();
    assert_eq!(
        err.to_string(),
        AppError::from(OAuthError::IssuerMismatch).to_string()
    );
    assert!(mock.hits().is_empty());
    assert!(load_session(&paths, &ids().0, &ids().1).unwrap().is_none());
}

#[test]
fn an_unsafe_token_endpoint_is_refused_before_the_browser_or_any_request() {
    let (home, env, mock) = (Home::new(), Env::new(), idp(200));
    let paths = home.paths();
    for url in [
        "https://platform.example.test/settings",
        "http://10.0.0.5/token",
    ] {
        let mut c = client(&mock.base);
        c.token_endpoint = url.into();
        let mut announced = false;
        let result = login_oauth_session(
            &env.ctx(&paths),
            &c,
            &AccountId::default(),
            OPTS,
            &mut |_| {
                announced = true;
                Ok(())
            },
        );
        assert!(result.is_err() && !announced, "{url}");
    }
    assert!(mock.hits().is_empty());
}

#[test]
fn a_stored_unsafe_endpoint_is_refused_at_refresh_time() {
    let (home, env) = (Home::new(), Env::new());
    let paths = home.paths();
    seed(&paths, "http://127.0.0.1:9", 1, Some(RT1));
    let (p, a) = ids();
    // Rewrite the record to point at a private address, as a tampered vault might.
    let stored = load_session(&paths, &p, &a).unwrap().unwrap();
    let mut record = stored.record.clone();
    record.token_endpoint = "http://10.0.0.5/token".into();
    let tokens = TokenSet {
        access_token: Zeroizing::new(AT1.into()),
        refresh_token: Some(Zeroizing::new(RT1.into())),
        expires_at: Some(1),
        scopes: vec![],
    };
    save_session(&paths, (&p, &a), &tokens, &record, SaveMode::Reauthorize).unwrap();
    assert!(fresh_access_token(&env.ctx(&paths), &p, &a, 100).is_err());
}

#[test]
fn eight_concurrent_refreshes_share_one_exchange_and_persist_the_rotation() {
    let (home, env) = (Home::new(), Env::new());
    let paths = home.paths();
    let count = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&count);
    let mock = Mock::start(move |_| {
        seen.fetch_add(1, Ordering::SeqCst);
        Reply {
            delay: Duration::from_millis(150),
            ..Reply::json(200, &token_json(AT2, Some(RT2)))
        }
    });
    let now = unix_now().unwrap();
    seed(&paths, &mock.base, now - 10, Some(RT1));
    let (p, a) = ids();
    let barrier = Barrier::new(8);
    let tokens: Vec<String> = std::thread::scope(|s| {
        let workers: Vec<_> = (0..8)
            .map(|_| {
                s.spawn(|| {
                    barrier.wait();
                    fresh_access_token(&env.ctx(&paths), &p, &a, now)
                        .unwrap()
                        .to_string()
                })
            })
            .collect();
        workers.into_iter().map(|w| w.join().unwrap()).collect()
    });
    assert_eq!(mock.hits().len(), 1);
    assert_eq!(count.load(Ordering::SeqCst), 1);
    assert!(tokens.iter().all(|t| t == AT2), "{}", tokens.len());
    let stored = load_session(&paths, &p, &a).unwrap().unwrap();
    assert_eq!(
        stored.refresh_token.as_deref().map(String::as_str),
        Some(RT2)
    );
    assert_eq!(
        stored.access_token.as_deref().map(String::as_str),
        Some(AT2)
    );
    assert_eq!(stored.record.metadata.rotated_at, Some(now));
    let form = &mock.hits()[0].body;
    assert_eq!(
        form_value(form, "grant_type").as_deref(),
        Some("refresh_token")
    );
    assert_eq!(form_value(form, "refresh_token").as_deref(), Some(RT1));
}

#[test]
fn a_fresh_token_is_returned_without_a_request_and_the_skew_margin_forces_a_refresh() {
    let (home, env, mock) = (Home::new(), Env::new(), idp(200));
    let paths = home.paths();
    let now = unix_now().unwrap();
    seed(&paths, &mock.base, now + SKEW_SECS + 100, Some(RT1));
    let (p, a) = ids();
    assert_eq!(
        &*fresh_access_token(&env.ctx(&paths), &p, &a, now).unwrap(),
        AT1
    );
    assert!(mock.hits().is_empty());
    // Inside the margin: still unexpired by the clock, but refreshed anyway.
    assert_eq!(
        &*fresh_access_token(&env.ctx(&paths), &p, &a, now + 101).unwrap(),
        AT2
    );
    assert_eq!(mock.hits().len(), 1);
}

#[test]
fn a_refresh_reply_without_a_new_refresh_token_keeps_the_old_one() {
    let (home, env) = (Home::new(), Env::new());
    let paths = home.paths();
    let mock = Mock::start(|_| Reply::json(200, &token_json(AT2, None)));
    seed(&paths, &mock.base, 1, Some(RT1));
    let (p, a) = ids();
    fresh_access_token(&env.ctx(&paths), &p, &a, 100).unwrap();
    let stored = load_session(&paths, &p, &a).unwrap().unwrap();
    assert_eq!(
        stored.refresh_token.as_deref().map(String::as_str),
        Some(RT1)
    );
}

#[test]
fn a_refused_refresh_revokes_the_session_and_leaks_nothing() {
    for status in [400, 401, 403] {
        let (home, env, mock) = (Home::new(), Env::new(), idp(status));
        let paths = home.paths();
        seed(&paths, &mock.base, 1, Some(RT1));
        let (p, a) = ids();
        let err = fresh_access_token(&env.ctx(&paths), &p, &a, 100).unwrap_err();
        let shown = format!("{err} {err:?}");
        assert!(
            !shown.contains(AT1) && !shown.contains(RT1),
            "{status}: {shown}"
        );
        assert_eq!(
            err.to_string(),
            AppError::from(OAuthError::ReauthRequired).to_string()
        );
        let stored = load_session(&paths, &p, &a).unwrap().unwrap();
        assert!(stored.record.metadata.revoked);
        assert_eq!(
            stored.record.metadata.status(100),
            crate::auth::AuthStatus::Revoked
        );
        assert!(stored.access_token.is_none() && stored.refresh_token.is_none());
        assert!(!contains(&vault_bytes(&home), AT1));
        // Refused for good: no further request is made.
        assert!(fresh_access_token(&env.ctx(&paths), &p, &a, 100).is_err());
        assert_eq!(mock.hits().len(), 1);
    }
}

#[test]
fn a_server_error_during_refresh_keeps_the_session_for_a_retry() {
    let (home, env) = (Home::new(), Env::new());
    let paths = home.paths();
    let mock = Mock::start(|_| Reply::json(503, "{}"));
    seed(&paths, &mock.base, 1, Some(RT1));
    let (p, a) = ids();
    assert!(fresh_access_token(&env.ctx(&paths), &p, &a, 100).is_err());
    let stored = load_session(&paths, &p, &a).unwrap().unwrap();
    assert!(!stored.record.metadata.revoked);
    assert_eq!(
        stored.refresh_token.as_deref().map(String::as_str),
        Some(RT1)
    );
}

#[test]
fn an_expired_token_with_no_refresh_token_needs_a_new_login() {
    let (home, env, mock) = (Home::new(), Env::new(), idp(200));
    let paths = home.paths();
    seed(&paths, &mock.base, 1, None);
    let (p, a) = ids();
    let err = fresh_access_token(&env.ctx(&paths), &p, &a, 100).unwrap_err();
    assert_eq!(
        err.to_string(),
        AppError::from(OAuthError::NoRefreshToken).to_string()
    );
    assert!(mock.hits().is_empty());
}

#[test]
fn revocation_calls_the_endpoint_then_persists_revoked() {
    let (home, env, mock) = (Home::new(), Env::new(), idp(200));
    let paths = home.paths();
    seed(&paths, &mock.base, unix_now().unwrap() + 9999, Some(RT1));
    let (p, a) = ids();
    assert_eq!(
        revoke_oauth_session(&env.ctx(&paths), &p, &a).unwrap(),
        RemoteRevocation::Done
    );
    let hits = mock.hits();
    assert_eq!(hits[0].path, "/revoke");
    assert_eq!(form_value(&hits[0].body, "token").as_deref(), Some(RT1));
    assert_eq!(
        form_value(&hits[0].body, "token_type_hint").as_deref(),
        Some("refresh_token")
    );
    let stored = load_session(&paths, &p, &a).unwrap().unwrap();
    assert!(stored.record.metadata.revoked && stored.access_token.is_none());
    let err = fresh_access_token(&env.ctx(&paths), &p, &a, 100).unwrap_err();
    assert_eq!(err.to_string(), crate::auth::AuthError::Revoked.to_string());
}

#[test]
fn revocation_without_an_endpoint_or_when_it_fails_still_revokes_locally() {
    let (home, env) = (Home::new(), Env::new());
    let paths = home.paths();
    let mock = Mock::start(|_| Reply::json(500, "{}"));
    seed(&paths, &mock.base, 9_999_999_999, Some(RT1));
    let (p, a) = ids();
    assert_eq!(
        revoke_oauth_session(&env.ctx(&paths), &p, &a).unwrap(),
        RemoteRevocation::Failed
    );
    assert!(
        load_session(&paths, &p, &a)
            .unwrap()
            .unwrap()
            .record
            .metadata
            .revoked
    );

    let home2 = Home::new();
    let paths2 = home2.paths();
    seed(&paths2, &mock.base, 9_999_999_999, Some(RT1));
    let mut stored = load_session(&paths2, &p, &a).unwrap().unwrap();
    stored.record.revocation_endpoint = None;
    let tokens = TokenSet {
        access_token: Zeroizing::new(AT1.into()),
        refresh_token: None,
        expires_at: None,
        scopes: vec![],
    };
    save_session(
        &paths2,
        (&p, &a),
        &tokens,
        &stored.record,
        SaveMode::Reauthorize,
    )
    .unwrap();
    assert_eq!(
        revoke_oauth_session(&env.ctx(&paths2), &p, &a).unwrap(),
        RemoteRevocation::Skipped
    );
    assert_eq!(mock.hits().len(), 1);
}

#[test]
fn reauthorization_replaces_the_tokens_of_an_existing_account_only() {
    let (home, env, mock) = (Home::new(), Env::new(), idp(200));
    let paths = home.paths();
    let (p, a) = ids();
    let c = client(&mock.base);
    let unknown =
        reauthorize_oauth_session(&env.ctx(&paths), &c, &a, OPTS, &mut |u| browse(u, None));
    assert!(unknown.is_err());
    assert!(mock.hits().is_empty());

    seed(&paths, &mock.base, 1, Some("rtok-old"));
    let again = login_oauth_session(&env.ctx(&paths), &c, &a, OPTS, &mut |u| browse(u, None));
    assert!(
        again.is_err(),
        "a login must not overwrite an existing account"
    );
    assert!(mock.hits().is_empty());

    revoke_oauth_session(&env.ctx(&paths), &p, &a).unwrap();
    reauthorize_oauth_session(&env.ctx(&paths), &c, &a, OPTS, &mut |u| browse(u, None)).unwrap();
    let stored = load_session(&paths, &p, &a).unwrap().unwrap();
    assert!(!stored.record.metadata.revoked);
    assert_eq!(
        stored.access_token.as_deref().map(String::as_str),
        Some(AT1)
    );
    assert_eq!(
        stored.refresh_token.as_deref().map(String::as_str),
        Some(RT1)
    );
    assert_eq!(
        &*fresh_access_token(&env.ctx(&paths), &p, &a, 100)
            .unwrap()
            .to_owned(),
        AT1
    );
}

#[test]
fn no_secret_reaches_debug_display_serialize_or_errors() {
    let (home, env, mock) = (Home::new(), Env::new(), idp(400));
    let paths = home.paths();
    seed(&paths, &mock.base, 1, Some(RT1));
    let (p, a) = ids();
    let stored = load_session(&paths, &p, &a).unwrap().unwrap();
    let record_json = serde_json::to_string(&stored.record).unwrap();
    let err = fresh_access_token(&env.ctx(&paths), &p, &a, 100).unwrap_err();
    for text in [
        format!("{stored:?}"),
        format!("{:?}", stored.record),
        record_json,
        format!("{err} {err:?}"),
    ] {
        assert!(!text.contains(AT1) && !text.contains(RT1), "{text}");
    }
}

const DEVICE_REPLY: &str = r#"{"device_code":"dev-test-OAUTH-0001","user_code":"ABCD-1234","verification_uri":"https://idp.example/activate","interval":1}"#;
const DEVICE_URN: &str = "urn:ietf:params:oauth:grant-type:device_code";

fn device_idp(token_status: u16, token_body: String) -> Mock {
    Mock::start(
        move |r| match (r.path.as_str(), form_value(&r.body, "grant_type")) {
            ("/device", _) => Reply::json(200, DEVICE_REPLY),
            ("/token", Some(g)) if g == DEVICE_URN => Reply::json(token_status, &token_body),
            _ => Reply::json(404, "{}"),
        },
    )
}

fn device_reauth(
    (env, paths): (&Env, &AppPaths),
    c: &OAuthClient,
    device_url: &str,
) -> (Result<CredentialRef, AppError>, String) {
    let mut prompt = Vec::new();
    let result = reauthorize_oauth_device(
        &env.ctx(paths),
        c,
        &AccountId::default(),
        (device_url, &mut prompt, &mut |_| {}),
    );
    (result, String::from_utf8(prompt).unwrap())
}

#[test]
fn device_reauthorization_replaces_both_tokens_and_clears_revoked() {
    let (home, env) = (Home::new(), Env::new());
    let mock = device_idp(200, token_json(AT2, Some(RT2)));
    let paths = home.paths();
    let (p, a) = ids();
    seed(&paths, &mock.base, 1, Some("rtok-old-DEVICE-0001"));
    revoke_oauth_session(&env.ctx(&paths), &p, &a).unwrap();
    let c = client(&mock.base);
    let (result, prompt) = device_reauth((&env, &paths), &c, &format!("{}/device", mock.base));
    result.unwrap();
    let stored = load_session(&paths, &p, &a).unwrap().unwrap();
    assert!(!stored.record.metadata.revoked);
    assert!(stored.record.metadata.expires_at.unwrap() > unix_now().unwrap());
    assert_eq!(
        stored.access_token.as_deref().map(String::as_str),
        Some(AT2)
    );
    assert_eq!(
        stored.refresh_token.as_deref().map(String::as_str),
        Some(RT2)
    );
    assert!(!contains(&vault_bytes(&home), "rtok-old-DEVICE-0001"));
    assert!(prompt.contains("ABCD-1234") && !prompt.contains("dev-test-OAUTH-0001"));
    assert!(!prompt.contains(AT2) && !prompt.contains(RT2));
}

#[test]
fn a_refused_device_reauthorization_stores_nothing_and_keeps_the_old_tokens() {
    let (home, env) = (Home::new(), Env::new());
    let mock = device_idp(400, r#"{"error":"access_denied"}"#.into());
    let paths = home.paths();
    let (p, a) = ids();
    seed(&paths, &mock.base, 1, Some("rtok-old-DEVICE-0001"));
    let before = load_session(&paths, &p, &a).unwrap().unwrap();
    let c = client(&mock.base);
    let (result, _) = device_reauth((&env, &paths), &c, &format!("{}/device", mock.base));
    let err = result.unwrap_err().to_string();
    assert!(
        !err.contains(AT1) && !err.contains("dev-test-OAUTH-0001"),
        "{err}"
    );
    let after = load_session(&paths, &p, &a).unwrap().unwrap();
    assert_eq!(after.record, before.record);
    assert_eq!(after.access_token.as_deref().map(String::as_str), Some(AT1));
    assert_eq!(
        after.refresh_token.as_deref().map(String::as_str),
        Some("rtok-old-DEVICE-0001")
    );
}

#[test]
fn unsafe_device_or_token_endpoints_are_refused_with_zero_requests() {
    let (home, env) = (Home::new(), Env::new());
    let mock = device_idp(200, token_json(AT2, Some(RT2)));
    let paths = home.paths();
    seed(&paths, &mock.base, 1, Some("rtok-old-DEVICE-0001"));
    let good = format!("{}/device", mock.base);
    let mut bad_token = client(&mock.base);
    bad_token.token_endpoint = "https://api.example.test/settings".into();
    for (c, device_url) in [
        (client(&mock.base), "https://api.example.test/settings"),
        (client(&mock.base), "http://10.0.0.5/device"),
        (bad_token, good.as_str()),
    ] {
        let (result, prompt) = device_reauth((&env, &paths), &c, device_url);
        assert!(matches!(result, Err(AppError::Config(_))));
        assert!(prompt.is_empty());
    }
    assert!(mock.hits().is_empty());
}

/// The browser, but a stray request with a forged state arrives first.
fn browse_with_stray(url: &str, real_follows: bool) {
    let query = url.split_once('?').unwrap().1;
    let redirect = form_value(query, "redirect_uri").unwrap();
    let state = form_value(query, "state").unwrap();
    let host = redirect
        .trim_start_matches("http://")
        .split('/')
        .next()
        .unwrap()
        .to_owned();
    std::thread::spawn(move || {
        use std::io::{Read, Write};
        let states: Vec<&str> = if real_follows {
            vec!["forged-state", state.as_str()]
        } else {
            vec!["forged-state"]
        };
        for s in states {
            let request = format!(
                "GET /callback?code=code-test-OAUTH-0001&state={s} HTTP/1.1\r\nHost: {host}\r\n\r\n"
            );
            let mut conn = std::net::TcpStream::connect(&host).unwrap();
            conn.write_all(request.as_bytes()).unwrap();
            let _ = conn.read_to_string(&mut String::new());
        }
    });
}

#[test]
fn a_stray_callback_before_the_real_one_does_not_abort_the_login() {
    let (home, env, mock) = (Home::new(), Env::new(), idp(200));
    let paths = home.paths();
    login_oauth_session(
        &env.ctx(&paths),
        &client(&mock.base),
        &AccountId::default(),
        OPTS,
        &mut |u| {
            browse_with_stray(u, true);
            Ok(())
        },
    )
    .unwrap();
    let stored = load_session(&paths, &ids().0, &ids().1).unwrap().unwrap();
    assert_eq!(
        stored.access_token.as_deref().map(String::as_str),
        Some(AT1)
    );
}

#[test]
fn stray_callbacks_alone_time_out_cleanly_without_a_token_request() {
    let (home, env, mock) = (Home::new(), Env::new(), idp(200));
    let paths = home.paths();
    let err = login_oauth_session(
        &env.ctx(&paths),
        &client(&mock.base),
        &AccountId::default(),
        Duration::from_millis(700),
        &mut |u| {
            browse_with_stray(u, false);
            Ok(())
        },
    )
    .unwrap_err();
    assert_eq!(
        err.to_string(),
        AppError::from(OAuthError::CallbackTimeout).to_string()
    );
    assert!(mock.hits().is_empty());
    assert!(load_session(&paths, &ids().0, &ids().1).unwrap().is_none());
}

/// What another process writes when it wins the refresh race: a new pair, expiring at `expires_at`.
pub(super) fn rotate_elsewhere(paths: &AppPaths, expires_at: u64) {
    let (p, a) = ids();
    let mut record = load_session(paths, &p, &a).unwrap().unwrap().record;
    record.metadata.rotated_at = Some(2);
    record.metadata.expires_at = Some(expires_at);
    let tokens = TokenSet {
        access_token: Zeroizing::new(AT2.into()),
        refresh_token: Some(Zeroizing::new(RT2.into())),
        expires_at: Some(expires_at),
        scopes: vec![],
    };
    save_session(paths, (&p, &a), &tokens, &record, SaveMode::Refresh).unwrap();
}

/// An IdP that, while our refresh is in flight, lets "process A" rotate the stored pair and then
/// refuses the stale refresh token it was sent.
fn racing_idp(dir: PathBuf, a_expires_at: u64) -> Mock {
    Mock::start(move |r| {
        let sent = form_value(&r.body, "refresh_token");
        assert_eq!(sent.as_deref(), Some(RT1));
        rotate_elsewhere(&paths_at(&dir), a_expires_at);
        Reply::json(400, r#"{"error":"invalid_grant"}"#)
    })
}

#[test]
fn a_stale_refresh_refused_after_another_process_rotated_keeps_that_process_tokens() {
    let (home, env) = (Home::new(), Env::new());
    let paths = home.paths();
    let mock = racing_idp(home.0.clone(), 4_000_000_000);
    seed(&paths, &mock.base, 1, Some(RT1));
    let (p, a) = ids();
    let token = fresh_access_token(&env.ctx(&paths), &p, &a, 100).unwrap();
    assert_eq!(token.as_str(), AT2);
    let stored = load_session(&paths, &p, &a).unwrap().unwrap();
    assert!(!stored.record.metadata.revoked);
    assert_eq!(
        stored.access_token.as_deref().map(String::as_str),
        Some(AT2)
    );
    assert_eq!(
        stored.refresh_token.as_deref().map(String::as_str),
        Some(RT2)
    );
    assert_ne!(
        stored.record.metadata.status(100),
        crate::auth::AuthStatus::Revoked
    );
}

#[test]
fn a_stale_refresh_with_the_rotated_token_also_expired_asks_to_retry_and_carries_no_token() {
    let (home, env) = (Home::new(), Env::new());
    let paths = home.paths();
    let mock = racing_idp(home.0.clone(), 50);
    seed(&paths, &mock.base, 1, Some(RT1));
    let (p, a) = ids();
    let err = fresh_access_token(&env.ctx(&paths), &p, &a, 100).unwrap_err();
    assert_eq!(
        err.to_string(),
        AppError::from(OAuthError::Rotated).to_string()
    );
    let shown = format!("{err} {err:?}");
    assert!(![AT1, AT2, RT1, RT2].iter().any(|t| shown.contains(t)));
    let stored = load_session(&paths, &p, &a).unwrap().unwrap();
    assert!(!stored.record.metadata.revoked);
    assert_eq!(
        stored.refresh_token.as_deref().map(String::as_str),
        Some(RT2)
    );
}

mod cache_purge {
    use super::*;
    use crate::catalog::cache::{cache_path, Cache, CacheKey};
    use crate::catalog::{scan, ModelEntry, Target};
    use crate::config::SecretString;

    fn token_key(paths: &AppPaths, base: &str) -> CacheKey {
        let target = Target {
            provider: "mockidp".into(),
            base_url: format!("{base}/v1"),
            key: Some(SecretString::new(AT1.to_owned())),
        };
        scan::cache_key(&scan::fp_key(&paths.athena_home), &target)
    }

    fn session_key(paths: &AppPaths, base: &str) -> CacheKey {
        let (p, a) = ids();
        scan::session_cache_key(
            &scan::fp_key(&paths.athena_home),
            (&p, &a),
            &format!("{base}/v1"),
        )
    }

    /// Plants one model under the old token's key and one under the session's key.
    fn plant(paths: &AppPaths, base: &str) -> [CacheKey; 2] {
        let keys = [token_key(paths, base), session_key(paths, base)];
        for key in &keys {
            scan::store(
                &paths.athena_home,
                key.clone(),
                vec![ModelEntry::discovered("m")],
            )
            .unwrap();
            assert_eq!(cached(paths, key), 1);
        }
        keys
    }

    fn cached(paths: &AppPaths, key: &CacheKey) -> usize {
        Cache::load(&cache_path(&paths.athena_home))
            .models(key)
            .len()
    }

    fn assert_gone(paths: &AppPaths, keys: &[CacheKey]) {
        for key in keys {
            assert_eq!(cached(paths, key), 0);
        }
    }

    #[test]
    fn revoking_a_session_purges_its_cached_models() {
        let (home, env, mock) = (Home::new(), Env::new(), idp(200));
        let paths = home.paths();
        seed(&paths, &mock.base, unix_now().unwrap() + 9999, Some(RT1));
        let keys = plant(&paths, &mock.base);
        let (p, a) = ids();
        revoke_oauth_session(&env.ctx(&paths), &p, &a).unwrap();
        assert_gone(&paths, &keys);
    }

    #[test]
    fn removing_a_session_purges_even_when_revoke_already_wiped_the_access_token() {
        let (home, env, mock) = (Home::new(), Env::new(), idp(200));
        let paths = home.paths();
        seed(&paths, &mock.base, unix_now().unwrap() + 9999, Some(RT1));
        let (p, a) = ids();
        revoke_oauth_session(&env.ctx(&paths), &p, &a).unwrap();
        assert!(load_session(&paths, &p, &a)
            .unwrap()
            .unwrap()
            .access_token
            .is_none());
        // With the token gone, only the session identity can still find the entries.
        let key = session_key(&paths, &mock.base);
        let store = |key: &CacheKey| {
            scan::store(
                &paths.athena_home,
                key.clone(),
                vec![ModelEntry::discovered("m")],
            )
            .unwrap();
        };
        store(&key);
        assert_eq!(cached(&paths, &key), 1);
        remove_oauth_session(&env.ctx(&paths), &p, &a).unwrap();
        assert_gone(&paths, &[key]);
    }

    #[test]
    fn a_refresh_that_rotates_the_token_purges_the_entries_of_the_old_one() {
        let (home, env, mock) = (Home::new(), Env::new(), idp(200));
        let paths = home.paths();
        seed(&paths, &mock.base, 1, Some(RT1));
        let keys = plant(&paths, &mock.base);
        let (p, a) = ids();
        let token = fresh_access_token(&env.ctx(&paths), &p, &a, 100).unwrap();
        assert_eq!(token.as_str(), AT2);
        assert_gone(&paths, &keys);
    }

    #[test]
    fn a_fresh_token_that_needs_no_refresh_keeps_its_cached_models() {
        let (home, env, mock) = (Home::new(), Env::new(), idp(200));
        let paths = home.paths();
        seed(&paths, &mock.base, unix_now().unwrap() + 9999, Some(RT1));
        let keys = plant(&paths, &mock.base);
        let (p, a) = ids();
        fresh_access_token(&env.ctx(&paths), &p, &a, 100).unwrap();
        for key in &keys {
            assert_eq!(cached(&paths, key), 1);
        }
    }

    #[test]
    fn reauthorizing_a_session_purges_the_entries_of_the_old_grant() {
        let (home, env, mock) = (Home::new(), Env::new(), idp(200));
        let paths = home.paths();
        seed(&paths, &mock.base, unix_now().unwrap() + 9999, Some(RT1));
        let keys = plant(&paths, &mock.base);
        let (_, a) = ids();
        let c = client(&mock.base);
        reauthorize_oauth_session(&env.ctx(&paths), &c, &a, OPTS, &mut |u| browse(u, None))
            .unwrap();
        assert_gone(&paths, &keys);
    }

    #[test]
    fn purging_one_session_leaves_another_accounts_entries() {
        let (home, env, mock) = (Home::new(), Env::new(), idp(200));
        let paths = home.paths();
        seed(&paths, &mock.base, unix_now().unwrap() + 9999, Some(RT1));
        let (p, a) = ids();
        let other = AccountId::new("other").unwrap();
        let fp = scan::fp_key(&paths.athena_home);
        let kept = scan::session_cache_key(&fp, (&p, &other), &format!("{}/v1", mock.base));
        scan::store(
            &paths.athena_home,
            kept.clone(),
            vec![ModelEntry::discovered("m")],
        )
        .unwrap();
        revoke_oauth_session(&env.ctx(&paths), &p, &a).unwrap();
        assert_eq!(cached(&paths, &kept), 1);
    }
}
