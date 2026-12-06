//! OAuth sessions as runtime credentials: resolution, refresh, coordination, removal, issuer rules.

use std::path::PathBuf;
use std::time::Duration;

use super::mock::{form_value, Mock, Reply};
use super::tests::client;
use super::tests_session::{
    browse, idp, ids, paths_at, rotate_elsewhere, seed, token_json, Env, Home, AT1, AT2, OPTS, RT1,
    RT2,
};
use super::*;
use crate::auth::{AccountId, AuthError};
use crate::catalog::cache::cache_path;
use crate::config::{AppPaths, SecretString};
use crate::credentials::oauth::{load_session, revoke_session};
use crate::credentials::{self, unix_now, AuthSource};
use crate::error::AppError;

const AT3: &str = "tok-test-OAUTH-0003";
const RT3: &str = "rtok-test-OAUTH-0003";
const API_KEY: &str = "sk-test-RUNTIME-0001-abcdef";
const FAR: u64 = 4_000_000_000;

fn no_env(_: &str) -> Option<String> {
    None
}

fn bearer(env: &Env, paths: &AppPaths) -> Result<Option<(AuthSource, SecretString)>, AppError> {
    let provider = ids().0;
    let found = credentials::lookup_for(&provider, &no_env, paths)?;
    credentials::or_session(found, &provider, paths, &env.agents)
}

fn refreshes(mock: &Mock) -> usize {
    mock.hits()
        .iter()
        .filter(|h| form_value(&h.body, "grant_type").as_deref() == Some("refresh_token"))
        .count()
}

#[test]
fn a_session_only_provider_resolves_its_access_token_without_a_request() {
    let (home, env, mock) = (Home::new(), Env::new(), idp(200));
    let paths = home.paths();
    seed(&paths, &mock.base, unix_now().unwrap() + 9999, Some(RT1));
    let (source, key) = bearer(&env, &paths).unwrap().unwrap();
    assert_eq!((source, key.expose()), (AuthSource::Stored, AT1));
    assert!(mock.hits().is_empty());
}

#[test]
fn no_session_and_no_key_resolves_to_nothing() {
    let (home, env) = (Home::new(), Env::new());
    assert!(bearer(&env, &home.paths()).unwrap().is_none());
}

#[test]
fn an_expired_session_refreshes_once_and_the_new_token_is_stored_and_reused() {
    let (home, env, mock) = (Home::new(), Env::new(), idp(200));
    let paths = home.paths();
    seed(&paths, &mock.base, 1, Some(RT1));
    assert_eq!(bearer(&env, &paths).unwrap().unwrap().1.expose(), AT2);
    assert_eq!(bearer(&env, &paths).unwrap().unwrap().1.expose(), AT2);
    assert_eq!(refreshes(&mock), 1);
}

#[test]
fn a_revoked_session_fails_closed_with_a_fixed_error_and_no_token() {
    let (home, env, mock) = (Home::new(), Env::new(), idp(200));
    let paths = home.paths();
    seed(&paths, &mock.base, unix_now().unwrap() + 9999, Some(RT1));
    let (p, a) = ids();
    revoke_session(&paths, &p, &a).unwrap();
    let err = bearer(&env, &paths).err().unwrap();
    assert_eq!(
        err.to_string(),
        AppError::from(AuthError::Revoked).to_string()
    );
    let shown = format!("{err} {err:?}");
    assert!(![AT1, AT2, RT1, RT2].iter().any(|t| shown.contains(t)));
    assert!(mock.hits().is_empty());
}

#[test]
fn an_api_key_or_env_key_wins_over_a_session_and_sends_no_request() {
    let (home, env, mock) = (Home::new(), Env::new(), idp(200));
    let paths = home.paths();
    let provider = ids().0;
    seed(&paths, &mock.base, 1, Some(RT1));
    credentials::save_credential(&paths, "mockidp", &SecretString::new(API_KEY.into())).unwrap();
    let (source, key) = bearer(&env, &paths).unwrap().unwrap();
    assert_eq!((source, key.expose()), (AuthSource::Stored, API_KEY));
    let with_env = |k: &str| (k == "MOCKIDP_API_KEY").then(|| "env-key-0001".to_owned());
    let found = credentials::lookup_for(&provider, &with_env, &paths).unwrap();
    let (source, key) = credentials::or_session(found, &provider, &paths, &env.agents)
        .unwrap()
        .unwrap();
    assert_eq!(
        (source, key.expose()),
        (AuthSource::Env("MOCKIDP_API_KEY".into()), "env-key-0001")
    );
    assert!(mock.hits().is_empty());
}

/// An IdP whose refresh reply arrives after another process already stored the newest pair.
fn rotating_idp(dir: PathBuf) -> Mock {
    Mock::start(move |r| {
        assert_eq!(form_value(&r.body, "refresh_token").as_deref(), Some(RT1));
        rotate_elsewhere(&paths_at(&dir), FAR);
        Reply::json(200, &token_json(AT3, Some(RT3)))
    })
}

#[test]
fn a_stale_refresh_never_overwrites_a_newer_stored_token() {
    let (home, env) = (Home::new(), Env::new());
    let paths = home.paths();
    let mock = rotating_idp(home.0.clone());
    seed(&paths, &mock.base, 1, Some(RT1));
    let (p, a) = ids();
    let used = fresh_access_token(&env.ctx(&paths), &p, &a, 100).unwrap();
    assert_eq!(
        used.as_str(),
        AT2,
        "the newest stored token is the one used"
    );
    let stored = load_session(&paths, &p, &a).unwrap().unwrap();
    assert_eq!(
        stored.access_token.as_deref().map(String::as_str),
        Some(AT2)
    );
    assert_eq!(
        stored.refresh_token.as_deref().map(String::as_str),
        Some(RT2)
    );
    // A second caller opens the vault from disk and uses the same newest token, no new exchange.
    let again = fresh_access_token(&env.ctx(&paths), &p, &a, 100).unwrap();
    assert_eq!(again.as_str(), AT2);
    assert_eq!(mock.hits().len(), 1);
}

fn plant_corrupt_cache(paths: &AppPaths) {
    std::fs::write(cache_path(&paths.athena_home), b"not json").unwrap();
}

#[test]
fn a_failing_cache_purge_keeps_the_session_and_a_retried_remove_completes() {
    let (home, env, mock) = (Home::new(), Env::new(), idp(200));
    let paths = home.paths();
    seed(&paths, &mock.base, unix_now().unwrap() + 9999, Some(RT1));
    plant_corrupt_cache(&paths);
    let (p, a) = ids();
    let err = remove_oauth_session(&env.ctx(&paths), &p, &a).unwrap_err();
    let shown = format!("{err} {err:?}");
    assert!(
        shown.contains("could not update the model cache"),
        "{shown}"
    );
    assert!(![AT1, RT1].iter().any(|t| shown.contains(t)));
    let kept = load_session(&paths, &p, &a).unwrap().unwrap();
    assert_eq!(kept.access_token.as_deref().map(String::as_str), Some(AT1));
    assert!(
        mock.hits().is_empty(),
        "nothing reached the provider either"
    );
    std::fs::remove_file(cache_path(&paths.athena_home)).unwrap();
    remove_oauth_session(&env.ctx(&paths), &p, &a).unwrap();
    assert!(load_session(&paths, &p, &a).unwrap().is_none());
}

#[test]
fn require_iss_rejects_a_missing_iss_on_the_browser_flow_before_the_token_request() {
    let (home, env, mock) = (Home::new(), Env::new(), idp(200));
    let paths = home.paths();
    let mut c = client(&mock.base);
    c.require_iss = true;
    let a = AccountId::default();
    let err =
        login_oauth_session(&env.ctx(&paths), &c, &a, OPTS, &mut |u| browse(u, None)).unwrap_err();
    assert_eq!(
        err.to_string(),
        AppError::from(OAuthError::IssuerMissing).to_string()
    );
    assert!(mock.hits().is_empty());
    assert!(load_session(&paths, &ids().0, &a).unwrap().is_none());
    let with_iss = Some(mock.base.as_str());
    login_oauth_session(&env.ctx(&paths), &c, &a, OPTS, &mut |u| browse(u, with_iss)).unwrap();
}

#[test]
fn require_iss_cannot_be_met_by_a_device_flow_which_has_no_issuer_so_it_is_refused() {
    let (home, env, mock) = (Home::new(), Env::new(), idp(200));
    let paths = home.paths();
    let mut c = client(&mock.base);
    c.require_iss = true;
    let a = AccountId::default();
    let url = format!("{}/device", mock.base);
    let mut out = Vec::new();
    let mut sleep = |_: Duration| {};
    let io = (
        url.as_str(),
        &mut out as &mut dyn std::io::Write,
        &mut sleep as &mut dyn FnMut(Duration),
    );
    let err = login_oauth_device(&env.ctx(&paths), &c, &a, io).unwrap_err();
    assert_eq!(
        err.to_string(),
        AppError::from(OAuthError::IssuerMissing).to_string()
    );
    assert!(mock.hits().is_empty());
    assert!(load_session(&paths, &ids().0, &a).unwrap().is_none());
}
