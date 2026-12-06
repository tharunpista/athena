//! `athena auth local` against loopback mock servers only.

use std::io::Cursor;

use super::auth_local::{run_with, Seams};
use crate::auth::local::LocalAuthMode;
use crate::auth::tests_local::{paths, record, serve, TOKEN};
use crate::auth::tests_subscription::Tmp;
use crate::auth::{AccountId, AuthProviderId};
use crate::cancel::CancelFlag;
use crate::catalog::cache::{cache_path, Cache};
use crate::catalog::{scan, ModelEntry, Target};
use crate::cli::LocalCommand;
use crate::config::{AppPaths, SecretString};
use crate::credentials::local as stored;
use crate::error::AppError;
use crate::provider::Agents;

fn env(key: &str) -> Option<String> {
    (key == "VLLM_TOK").then(|| TOKEN.to_owned())
}

fn connect(provider: &str, endpoint: Option<&str>, token: (Option<&str>, bool)) -> LocalCommand {
    LocalCommand::Connect {
        provider: provider.to_owned(),
        account: "default".to_owned(),
        endpoint: endpoint.map(str::to_owned),
        token_from_env: token.0.map(str::to_owned),
        token_stdin: token.1,
        allow_lan: false,
    }
}

fn run(paths: &AppPaths, action: &LocalCommand, stdin: &str) -> (Result<(), AppError>, String) {
    let (agents, cancel) = (Agents::new(5), CancelFlag::new());
    let seams = Seams {
        agents: &agents,
        cancel: &cancel,
        stdin_tty: false,
    };
    let mut out = Vec::new();
    let result = run_with(
        action,
        paths,
        &seams,
        (&env, Cursor::new(stdin.to_owned())),
        &mut out,
    );
    (result, String::from_utf8(out).unwrap())
}

fn status(paths: &AppPaths) -> String {
    run(paths, &LocalCommand::Status, "").1
}

#[test]
fn connect_without_a_token_stores_after_a_good_probe_and_status_lists_it() {
    let (home, mock) = (Tmp::new("cmd"), serve(None));
    let paths = paths(&home.0);
    let url = format!("{}/v1", mock.base);
    let (result, out) = run(&paths, &connect("ollama", Some(&url), (None, false)), "");
    result.unwrap();
    assert!(
        out.contains("ollama/default") && out.contains("local_endpoint"),
        "{out}"
    );
    let listed = status(&paths);
    let want = format!("ollama/default auth=none url={url} allow_non_loopback=false");
    assert!(listed.contains(&want), "{listed}");
}

#[test]
fn a_failed_probe_stores_nothing() {
    let (home, mock) = (Tmp::new("cmd"), serve(Some(TOKEN)));
    let paths = paths(&home.0);
    let url = format!("{}/v1", mock.base);
    let (result, out) = run(&paths, &connect("vllm", Some(&url), (None, false)), "");
    let err = result.unwrap_err();
    assert!(
        matches!(&err, AppError::Config(m) if m.contains("requires authentication")),
        "{err}"
    );
    assert!(!format!("{err}{out}").contains(TOKEN));
    assert!(status(&paths).is_empty());
}

#[test]
fn token_from_env_and_token_from_stdin_both_connect_and_never_print() {
    for (token, stdin) in [
        ((Some("VLLM_TOK"), false), ""),
        ((None, true), "local-tok-test-CHUNK10-0001\n"),
    ] {
        let (home, mock) = (Tmp::new("cmd"), serve(Some(TOKEN)));
        let paths = paths(&home.0);
        let url = format!("{}/v1", mock.base);
        let (result, out) = run(&paths, &connect("vllm", Some(&url), token), stdin);
        result.unwrap();
        let listed = status(&paths);
        assert!(listed.contains("auth=bearer_token"), "{listed}");
        assert!(!format!("{out}{listed}").contains(TOKEN));
        let id = AuthProviderId::new("vllm").unwrap();
        let found = stored::selected(&paths, &id).unwrap().unwrap();
        assert_eq!(found.token().map(|t| t.as_str()), Some(TOKEN));
    }
}

#[test]
fn a_rejected_token_and_a_missing_endpoint_are_refused() {
    let (home, mock) = (Tmp::new("cmd"), serve(Some("some-other-token")));
    let paths = paths(&home.0);
    let url = format!("{}/v1", mock.base);
    let (result, out) = run(
        &paths,
        &connect("vllm", Some(&url), (Some("VLLM_TOK"), false)),
        "",
    );
    let err = result.unwrap_err();
    assert!(
        matches!(&err, AppError::Config(m) if m.contains("rejected")),
        "{err}"
    );
    assert!(!format!("{err}{out}").contains(TOKEN));
    for provider in ["vllm", "llamacpp"] {
        let (result, _) = run(&paths, &connect(provider, None, (None, false)), "");
        assert!(matches!(result, Err(AppError::Usage(m)) if m.contains("--endpoint")));
    }
    let (result, _) = run(&paths, &connect("openai", Some(&url), (None, false)), "");
    assert!(matches!(result, Err(AppError::Usage(_))));
    assert!(status(&paths).is_empty());
}

#[test]
fn a_token_on_a_terminal_is_refused() {
    let home = Tmp::new("cmd");
    let paths = paths(&home.0);
    let (agents, cancel) = (Agents::new(1), CancelFlag::new());
    let seams = Seams {
        agents: &agents,
        cancel: &cancel,
        stdin_tty: true,
    };
    let action = connect("vllm", Some("http://127.0.0.1:9/v1"), (None, true));
    let got = run_with(
        &action,
        &paths,
        &seams,
        (&env, Cursor::new(String::new())),
        &mut Vec::new(),
    );
    assert!(matches!(got, Err(AppError::Usage(_))));
}

fn plant(paths: &AppPaths, url: &str, key: Option<&str>) -> crate::catalog::cache::CacheKey {
    let target = Target {
        provider: "vllm".into(),
        base_url: url.into(),
        key: key.map(|k| SecretString::new(k.to_owned())),
    };
    let key = scan::cache_key(&scan::fp_key(&paths.athena_home), &target);
    scan::store(
        &paths.athena_home,
        key.clone(),
        vec![ModelEntry::discovered("m")],
    )
    .unwrap();
    key
}

fn remove() -> LocalCommand {
    LocalCommand::Remove {
        provider: "vllm".into(),
        account: "default".into(),
    }
}

#[test]
fn remove_deletes_the_record_and_token_and_purges_cached_models() {
    let (home, mock) = (Tmp::new("cmd"), serve(Some(TOKEN)));
    let paths = paths(&home.0);
    let url = format!("{}/v1", mock.base);
    run(
        &paths,
        &connect("vllm", Some(&url), (Some("VLLM_TOK"), false)),
        "",
    )
    .0
    .unwrap();
    let keys = [plant(&paths, &url, Some(TOKEN)), plant(&paths, &url, None)];
    let (result, out) = run(&paths, &remove(), "");
    result.unwrap();
    assert!(out.contains("vllm/default removed"), "{out}");
    let cache = Cache::load(&cache_path(&paths.athena_home));
    assert!(keys.iter().all(|k| cache.models(k).is_empty()));
    let id = AuthProviderId::new("vllm").unwrap();
    assert!(stored::selected(&paths, &id).unwrap().is_none());
    assert!(status(&paths).is_empty());
}

#[test]
fn remove_unregisters_the_endpoint_so_no_stale_url_stays_trusted() {
    let (home, mock) = (Tmp::new("cmd-stale"), serve(Some(TOKEN)));
    let paths = paths(&home.0);
    let url = format!("{}/v1", mock.base);
    run(
        &paths,
        &connect("vllm", Some(&url), (Some("VLLM_TOK"), false)),
        "",
    )
    .0
    .unwrap();
    let mut providers = Default::default();
    crate::credentials::local::merge_into(&paths, &mut providers).unwrap();
    assert!(crate::provider::local_endpoint_flag(&url).is_some());
    run(&paths, &remove(), "").0.unwrap();
    assert!(crate::provider::local_endpoint_flag(&url).is_none());
}

#[test]
fn a_failed_purge_keeps_the_record() {
    let (home, mock) = (Tmp::new("cmd"), serve(None));
    let paths = paths(&home.0);
    let url = format!("{}/v1", mock.base);
    run(&paths, &connect("vllm", Some(&url), (None, false)), "")
        .0
        .unwrap();
    std::fs::write(cache_path(&paths.athena_home), b"{ not json").unwrap();
    let (result, _) = run(&paths, &remove(), "");
    assert!(matches!(result, Err(AppError::Runtime(m)) if m.contains("model cache")));
    let listed = stored::list(&paths).unwrap();
    assert_eq!(listed.len(), 1);
    let want = record(&url, LocalAuthMode::None, false);
    assert_eq!(listed[0].2, want);
    assert_eq!(listed[0].1, AccountId::default());
}

#[test]
fn removing_an_unknown_endpoint_is_an_error() {
    let home = Tmp::new("cmd");
    let (result, _) = run(&paths(&home.0), &remove(), "");
    assert!(matches!(result, Err(AppError::Usage(_))));
}
