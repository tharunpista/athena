//! OAuth sessions through the injected-reader loop: `/connect` device login, restart recovery, and
//! chat or model listing with a session as the only credential. Each `boot` is a new process.

use std::collections::BTreeMap;
use std::io::Cursor;
use std::path::{Path, PathBuf};

use super::mock::{Beh, Mock};
use super::*;
use crate::auth::oauth::mock::{form_value, Mock as Idp, Reply};
use crate::auth::{AccountId, AuthProviderId, TokenMetadata};
use crate::config::Config;
use crate::credentials;
use crate::credentials::oauth::{
    load_session, revoke_session, save_session, OAuthRecord, SaveMode,
};

const AT_DEVICE: &str = "tok-test-DEVICE-0001";
const RT_DEVICE: &str = "rtok-test-DEVICE-0001";
const AT_SEEDED: &str = "tok-test-SEEDED-0001";
const RT_SEEDED: &str = "rtok-test-SEEDED-0001";
const AT_FRESH: &str = "tok-test-REFRESHED-0001";
const API_KEY: &str = "sk-test-CHATKEY-0001-abcdef";
const CLIENT_ID: &str = "cid-test-0001";
static MODELS: [(&str, Beh); 1] = [("good-model", Beh::Good)];

struct Temp(PathBuf);

impl Drop for Temp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn paths_in(dir: &Path) -> AppPaths {
    AppPaths {
        athena_home: dir.join("home"),
        config_file: dir.join("home").join("config.toml"),
        sessions_dir: dir.join("s"),
    }
}

fn boot(dir: &Path, input: &str, client_id: Option<&'static str>) -> (String, String) {
    let home = dir.join("home").to_string_lossy().into_owned();
    let env = move |k: &str| match k {
        "ATHENA_HOME" => Some(home.clone()),
        "ATHENA_OLLAMA_CLIENT_ID" => client_id.map(str::to_owned),
        _ => None,
    };
    let cli = <Cli as clap::Parser>::try_parse_from(["athena"]).unwrap();
    let (config, paths): (Config, AppPaths) = load_startup(&cli, &env, dir).unwrap();
    let active = initial_model(config.model, &config.providers).unwrap();
    let http = provider::Agents::new(5);
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let settings = Settings {
        root: dir,
        mode: WorkMode::Auto,
        max_turns: 4,
        dir,
        id: "s1",
        prior: Vec::new(),
        cancel: &CancelFlag::new(),
        model: active,
        connect: Some(Connect {
            providers: config.providers,
            paths: &paths,
            http: &http,
            env: &env,
            session_keys: BTreeMap::new(),
            subscription: None,
        }),
    };
    let mut broker = CredentialBroker::new();
    let (cancel, schemas) = (CancelFlag::new(), tools::schemas());
    run_loop(
        &mut Cursor::new(input.as_bytes().to_vec()),
        &mut out,
        &mut err,
        settings,
        |t, messages, on_delta| {
            broker_chat(
                &mut broker,
                &http,
                (&cancel, &schemas),
                t,
                messages,
                on_delta,
            )
        },
        |_, _| Ok(String::new()),
    )
    .unwrap();
    (
        String::from_utf8(out).unwrap(),
        String::from_utf8(err).unwrap(),
    )
}

/// An IdP with a device endpoint and a token endpoint that serves the device and refresh grants.
fn idp() -> Idp {
    Idp::start(move |r| {
        let grant = form_value(&r.body, "grant_type").unwrap_or_default();
        match (r.path.as_str(), grant.as_str()) {
            ("/device", _) => Reply::json(
                200,
                r#"{"device_code":"dev-test-0001","user_code":"ABCD-EFGH","verification_uri":"http://127.0.0.1/verify","interval":1,"expires_in":60}"#,
            ),
            ("/token", g) if g.ends_with("device_code") => Reply::json(
                200,
                &format!(
                    r#"{{"access_token":"{AT_DEVICE}","refresh_token":"{RT_DEVICE}","expires_in":3600,"scope":"chat","token_type":"Bearer"}}"#
                ),
            ),
            ("/token", "refresh_token") => Reply::json(
                200,
                &format!(
                    r#"{{"access_token":"{AT_FRESH}","refresh_token":"rtok-test-REFRESHED-0001","expires_in":3600,"token_type":"Bearer"}}"#
                ),
            ),
            _ => Reply::json(404, "{}"),
        }
    })
}

/// A temp home whose config points `ollama` at the chat mock (and at the IdP when `device`).
fn setup(tag: &str, chat: &Mock, device: Option<&Idp>) -> (Temp, AppPaths) {
    let dir = std::env::temp_dir().join(format!("athena-oauthrt-{}-{tag}", std::process::id()));
    std::fs::create_dir_all(dir.join("home")).unwrap();
    let urls = device.map_or(String::new(), |i| {
        format!(
            "device_url = \"{0}/device\"\ntoken_url = \"{0}/token\"\n",
            i.base
        )
    });
    let config = format!(
        "model = \"ollama/good-model\"\n[providers.ollama]\nbase_url = \"{}\"\n{urls}",
        chat.base
    );
    std::fs::write(dir.join("home").join("config.toml"), config).unwrap();
    let paths = paths_in(&dir);
    crate::auth::tests_policy::any_for_local_ids(&paths);
    (Temp(dir), paths)
}

fn seed_session(paths: &AppPaths, token_endpoint: &str, expires_at: u64) {
    let tokens = crate::auth::oauth::TokenSet {
        access_token: zeroize::Zeroizing::new(AT_SEEDED.into()),
        refresh_token: Some(zeroize::Zeroizing::new(RT_SEEDED.into())),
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
        scopes: vec![],
        client_id: CLIENT_ID.into(),
        token_endpoint: token_endpoint.to_owned(),
        revocation_endpoint: None,
    };
    let ids = (&provider_id(), &AccountId::default());
    save_session(paths, ids, &tokens, &record, SaveMode::New).unwrap();
}

fn provider_id() -> AuthProviderId {
    AuthProviderId::new("ollama").unwrap()
}

fn bearers(mock: &Mock) -> Vec<String> {
    mock.heads()
        .iter()
        .filter(|h| h.contains("\"stream\":true"))
        .filter_map(|h| {
            let lower = h.to_ascii_lowercase();
            let at = lower.find("authorization: bearer ")? + "authorization: bearer ".len();
            Some(h[at..].lines().next().unwrap_or("").trim().to_owned())
        })
        .collect()
}

fn refreshes(idp: &Idp) -> usize {
    idp.hits()
        .iter()
        .filter(|h| form_value(&h.body, "grant_type").as_deref() == Some("refresh_token"))
        .count()
}

const FUTURE: u64 = 4_000_000_000;

#[test]
fn a_session_only_provider_chats_with_its_access_token_as_the_bearer() {
    let chat = Mock::start(&MODELS);
    let (_dir, paths) = setup("chat", &chat, None);
    seed_session(&paths, "http://127.0.0.1:9/token", FUTURE);
    let (out, err) = boot(&_dir.0, "hello\n/exit\n", None);
    assert!(out.contains("hi"), "{out} {err}");
    assert_eq!(bearers(&chat), [AT_SEEDED]);
    assert!(!out.contains(AT_SEEDED) && !err.contains(AT_SEEDED));
}

#[test]
fn an_expired_session_refreshes_once_and_the_chat_uses_the_new_token() {
    let (chat, idp) = (Mock::start(&MODELS), idp());
    let (dir, paths) = setup("refresh", &chat, None);
    seed_session(&paths, &format!("{}/token", idp.base), 1);
    let (out, err) = boot(&dir.0, "hello\n/exit\n", None);
    assert!(out.contains("hi"), "{out} {err}");
    boot(&dir.0, "hello again\n/exit\n", None);
    assert_eq!(bearers(&chat), [AT_FRESH, AT_FRESH]);
    assert_eq!(
        refreshes(&idp),
        1,
        "the second process found the stored token"
    );
}

#[test]
fn a_revoked_session_fails_closed_before_any_request() {
    let chat = Mock::start(&MODELS);
    let (dir, paths) = setup("revoked", &chat, None);
    seed_session(&paths, "http://127.0.0.1:9/token", FUTURE);
    revoke_session(&paths, &provider_id(), &AccountId::default()).unwrap();
    let (out, err) = boot(&dir.0, "hello\n/exit\n", None);
    assert!(err.contains("credential is revoked"), "{err}");
    assert!(bearers(&chat).is_empty() && chat.heads().is_empty());
    for text in [&out, &err] {
        assert!(!text.contains(AT_SEEDED) && !text.contains(RT_SEEDED));
    }
}

#[test]
fn a_stored_api_key_wins_over_a_session() {
    let (chat, idp) = (Mock::start(&MODELS), idp());
    let (dir, paths) = setup("precedence", &chat, None);
    seed_session(&paths, &format!("{}/token", idp.base), 1);
    credentials::save_credential(&paths, "ollama", &SecretString::new(API_KEY.into())).unwrap();
    boot(&dir.0, "hello\n/exit\n", None);
    assert_eq!(bearers(&chat), [API_KEY]);
    assert!(idp.hits().is_empty(), "the session was never touched");
}

#[test]
fn model_listing_uses_the_session_token() {
    let chat = Mock::start(&MODELS);
    let (dir, paths) = setup("list", &chat, None);
    seed_session(&paths, "http://127.0.0.1:9/token", FUTURE);
    boot(&dir.0, "/refresh-models\n/exit\n", None);
    let listing = chat
        .heads()
        .into_iter()
        .find(|h| h.starts_with("GET /v1/models"));
    let head = listing
        .expect("the models endpoint was queried")
        .to_ascii_lowercase();
    assert!(head.contains(&format!(
        "authorization: bearer {}",
        AT_SEEDED.to_ascii_lowercase()
    )));
}

#[test]
fn a_device_login_stores_full_metadata_and_a_new_process_resolves_the_session() {
    let (chat, idp) = (Mock::start(&MODELS), idp());
    let (dir, paths) = setup("device", &chat, Some(&idp));
    let (out, err) = boot(&dir.0, "/connect\nollama\n2\n/exit\n", Some(CLIENT_ID));
    assert!(out.contains("connected ollama"), "{out} {err}");
    let (p, a) = (provider_id(), AccountId::default());
    let stored = load_session(&paths, &p, &a).unwrap().unwrap();
    let record = &stored.record;
    assert_eq!(record.client_id, CLIENT_ID);
    assert_eq!(record.token_endpoint, format!("{}/token", idp.base));
    assert_eq!(record.scopes, ["chat"]);
    assert!(record
        .metadata
        .expires_at
        .is_some_and(|t| t > crate::credentials::unix_now().unwrap()));
    assert_eq!(
        stored.refresh_token.as_deref().map(String::as_str),
        Some(RT_DEVICE)
    );
    for hit in idp.hits() {
        assert_eq!(
            form_value(&hit.body, "client_id").as_deref(),
            Some(CLIENT_ID)
        );
    }
    // A new process, with no client id configured, finds the stored session and chats with it.
    let (out, err) = boot(&dir.0, "hello\n/exit\n", None);
    assert!(out.contains("hi"), "{out} {err}");
    assert_eq!(bearers(&chat), [AT_DEVICE]);
    let shown = format!("{out}{err}");
    assert!(![AT_DEVICE, RT_DEVICE, CLIENT_ID]
        .iter()
        .any(|s| shown.contains(s)));
}
