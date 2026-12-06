//! Local endpoints against loopback mock servers only: no network and no real runtime.

use std::net::TcpListener;
use std::path::Path;

use serde_json::json;
use zeroize::Zeroizing;

use super::local::{
    default_endpoint, probe, LocalAuthMode, LocalEndpoint, LocalError, LocalRecord,
};
use super::oauth::mock::{Mock, Reply};
use super::policy;
use super::tests_subscription::Tmp;
use super::{AccountId, AuthProviderId, AuthType};
use crate::cancel::CancelFlag;
use crate::config::{AppPaths, SecretString};
use crate::credentials::{self, local as stored};
use crate::error::AppError;
use crate::provider::{self, Agents};

pub(crate) const TOKEN: &str = "local-tok-test-CHUNK10-0001";
const SSE: &str = "data: {\"choices\":[{\"delta\":{\"content\":\"hello\"}}]}\n\ndata: [DONE]\n\n";

pub(crate) fn paths(home: &Path) -> AppPaths {
    let home = home.to_str().unwrap().to_owned();
    AppPaths::from_lookup(
        &move |k| (k == "ATHENA_HOME").then(|| home.clone()),
        Path::new("."),
    )
    .unwrap()
}

/// An OpenAI-compatible server; with `required` it answers 401 (echoing the token) without it.
pub(crate) fn serve(required: Option<&'static str>) -> Mock {
    Mock::start(move |req| {
        if let Some(t) = required {
            if req.authorization.as_deref() != Some(&format!("Bearer {t}")) {
                return Reply::json(401, &format!(r#"{{"error":{{"message":"{t}"}}}}"#));
            }
        }
        match req.path.as_str() {
            "/v1/models" => Reply::json(200, r#"{"data":[{"id":"qwen"},{"id":"llama3"}]}"#),
            "/v1/chat/completions" => Reply::json(200, SSE),
            _ => Reply::json(404, "{}"),
        }
    })
}

pub(crate) fn record(url: &str, mode: LocalAuthMode, lan: bool) -> LocalRecord {
    LocalRecord {
        base_url: url.to_owned(),
        auth_mode: mode,
        allow_non_loopback: lan,
    }
}

pub(crate) fn endpoint(provider: &str, rec: LocalRecord, token: bool) -> LocalEndpoint {
    let token = token.then(|| Zeroizing::new(TOKEN.to_owned()));
    LocalEndpoint::new(
        AuthProviderId::new(provider).unwrap(),
        AccountId::default(),
        rec,
        token,
    )
    .unwrap()
}

fn chat(agents: &Agents, provider: &str, url: &str, key: Option<&SecretString>) -> String {
    let messages = json!([{"role": "user", "content": "hi"}]);
    let route = agents.route(provider, url).unwrap();
    provider::stream_chat_with(&route, key, "llama3", &messages, None, &mut |_| Ok(()))
        .unwrap()
        .text
}

#[test]
fn unauthenticated_endpoint_registers_probes_lists_and_chats_without_authorization() {
    let (home, mock, agents) = (Tmp::new("local"), serve(None), Agents::new(5));
    let paths = paths(&home.0);
    let url = format!("{}/v1", mock.base);
    let ep = endpoint("ollama", record(&url, LocalAuthMode::None, false), false);
    assert_eq!(
        probe(&agents, &ep, &CancelFlag::new()).unwrap(),
        ["llama3", "qwen"]
    );
    stored::save(&paths, &ep).unwrap();

    let mut providers = Default::default();
    stored::merge_into(&paths, &mut providers).unwrap();
    assert_eq!(providers["ollama"].base_url, url);
    let id = AuthProviderId::new("ollama").unwrap();
    assert!(credentials::or_session(None, &id, &paths, &agents)
        .unwrap()
        .is_none());

    let listed = provider::list_models_with(&agents.route("ollama", &url).unwrap(), None);
    assert_eq!(listed.unwrap(), ["llama3", "qwen"]);
    assert_eq!(chat(&agents, "ollama", &url, None), "hello");
    let hits = mock.hits();
    assert_eq!(hits.len(), 3);
    assert!(hits.iter().all(|h| h.authorization.is_none()), "{hits:?}");
}

#[test]
fn token_endpoint_fails_without_the_token_and_chats_with_it() {
    let (home, mock, agents) = (Tmp::new("local"), serve(Some(TOKEN)), Agents::new(5));
    let paths = paths(&home.0);
    let url = format!("{}/v1", mock.base);

    let bare = endpoint("vllm", record(&url, LocalAuthMode::None, false), false);
    let err = probe(&agents, &bare, &CancelFlag::new()).unwrap_err();
    assert_eq!(err, LocalError::AuthRequired);

    let ep = endpoint(
        "vllm",
        record(&url, LocalAuthMode::BearerToken, false),
        true,
    );
    assert_eq!(
        probe(&agents, &ep, &CancelFlag::new()).unwrap(),
        ["llama3", "qwen"]
    );
    stored::save(&paths, &ep).unwrap();
    let id = AuthProviderId::new("vllm").unwrap();
    let (_, key) = credentials::or_session(None, &id, &paths, &agents)
        .unwrap()
        .unwrap();
    assert_eq!(key.expose(), TOKEN);
    stored::merge_into(&paths, &mut Default::default()).unwrap();
    assert_eq!(chat(&agents, "vllm", &url, Some(&key)), "hello");
    let last = mock.hits().pop().unwrap();
    assert_eq!(
        last.authorization.as_deref(),
        Some(&*format!("Bearer {TOKEN}"))
    );
}

#[test]
fn a_local_token_reaches_only_its_own_validated_endpoint() {
    let (home, mock, other, agents) = (
        Tmp::new("local"),
        serve(Some(TOKEN)),
        serve(Some(TOKEN)),
        Agents::new(5),
    );
    let paths = paths(&home.0);
    let own = format!("{}/v1", mock.base);
    let ep = endpoint(
        "vllm",
        record(&own, LocalAuthMode::BearerToken, false),
        true,
    );
    stored::save(&paths, &ep).unwrap();

    let id = AuthProviderId::new("vllm").unwrap();
    let request = policy::Request {
        provider: &id,
        model: None,
        requested: None,
        generic_key: false,
        session_key: None,
    };
    let no_env = |_: &str| None::<String>;
    let resolved = policy::resolve(&paths, &no_env, &agents, &request).unwrap();
    assert!(resolved.key.is_some());
    resolved.check_destination("vllm", &own).unwrap();
    resolved
        .check_destination("vllm", &format!("{own}/"))
        .unwrap();

    // Another loopback server, even one that accepts the token, is refused before any request.
    let foreign = format!("{}/v1", other.base);
    let err = resolved
        .check_destination("vllm", &foreign)
        .unwrap_err()
        .to_string();
    assert!(!err.contains(TOKEN) && !err.contains(&other.base), "{err}");
    assert!(other.hits().is_empty());

    // The LAN flag must match the one the endpoint was validated with.
    let widened = policy::Resolved {
        route: policy::Route::Credential(AuthType::LocalEndpoint),
        key: None,
        endpoint: Some(policy::BoundEndpoint {
            base_url: own.clone(),
            allow_non_loopback: true,
        }),
        account: None,
        fallback: Vec::new(),
    };
    assert!(widened.check_destination("vllm", &own).is_err());
}

#[test]
fn a_401_with_no_auth_mode_is_auth_required_and_echoes_nothing() {
    let (mock, agents) = (serve(Some(TOKEN)), Agents::new(5));
    let url = format!("{}/v1", mock.base);
    let ep = endpoint("lmstudio", record(&url, LocalAuthMode::None, false), false);
    let err = probe(&agents, &ep, &CancelFlag::new()).unwrap_err();
    assert_eq!(err, LocalError::AuthRequired);
    let shown = format!("{err} {err:?} {}", AppError::from(err.clone()));
    assert!(!shown.contains(TOKEN), "{shown}");
    assert!(!shown.contains("message"), "{shown}");
    assert!(matches!(AppError::from(err), AppError::Config(_)));
}

#[test]
fn a_closed_port_is_unreachable() {
    let port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let url = format!("http://127.0.0.1:{port}/v1");
    let ep = endpoint("ollama", record(&url, LocalAuthMode::None, false), false);
    let err = probe(&Agents::new(2), &ep, &CancelFlag::new()).unwrap_err();
    assert_eq!(err, LocalError::Unreachable);
}

#[test]
fn an_unparseable_models_reply_is_a_bad_reply() {
    let mock = Mock::start(|_| Reply::json(200, r#"{"nope":1}"#));
    let url = format!("{}/v1", mock.base);
    let ep = endpoint("ollama", record(&url, LocalAuthMode::None, false), false);
    let err = probe(&Agents::new(5), &ep, &CancelFlag::new()).unwrap_err();
    assert_eq!(err, LocalError::BadReply);
}

fn built(provider: &str, url: &str, mode: LocalAuthMode, lan: bool) -> Result<(), LocalError> {
    let token = (mode == LocalAuthMode::BearerToken).then(|| Zeroizing::new(TOKEN.to_owned()));
    LocalEndpoint::new(
        AuthProviderId::new(provider).unwrap(),
        AccountId::default(),
        record(url, mode, lan),
        token,
    )
    .map(|_| ())
}

#[test]
fn adversarial_urls_follow_the_policy() {
    let none = LocalAuthMode::None;
    let lan = "https://192.168.1.20:8000/v1";
    assert!(matches!(
        built("vllm", lan, none, false),
        Err(LocalError::UrlRefused(_))
    ));
    assert!(built("vllm", lan, none, true).is_ok());
    for url in [
        "http://169.254.169.254/v1",
        "https://169.254.169.254/latest",
        "http://[fe80::1]:8000/v1",
        "http://example.com/v1",
        "http://192.168.1.20:8000/v1",
    ] {
        for flag in [false, true] {
            let got = built("vllm", url, none, flag);
            assert!(
                matches!(got, Err(LocalError::UrlRefused(_))),
                "{url} {flag}"
            );
        }
    }
    assert!(built("llamacpp", "http://127.0.0.1:8080/v1", none, false).is_ok());
    assert!(built("llamacpp", "http://[::1]:8080/v1", none, false).is_ok());
    assert!(built("llamacpp", "http://localhost:8080/v1", none, false).is_ok());
}

#[test]
fn a_cloud_provider_is_never_a_local_endpoint() {
    for provider in ["openai", "anthropic", "nvidia"] {
        let url = "http://127.0.0.1:8000/v1";
        let got = built(provider, url, LocalAuthMode::None, false);
        assert_eq!(got, Err(LocalError::CloudProvider), "{provider}");
        let got = built(provider, url, LocalAuthMode::BearerToken, true);
        assert_eq!(got, Err(LocalError::CloudProvider), "{provider}");
    }
}

#[test]
fn mode_and_token_must_agree() {
    let url = "http://127.0.0.1:8000/v1";
    let make = |mode, token: Option<&str>| {
        LocalEndpoint::new(
            AuthProviderId::new("vllm").unwrap(),
            AccountId::default(),
            record(url, mode, false),
            token.map(|t| Zeroizing::new(t.to_owned())),
        )
        .map(|_| ())
    };
    assert_eq!(
        make(LocalAuthMode::BearerToken, None),
        Err(LocalError::TokenMismatch)
    );
    assert_eq!(
        make(LocalAuthMode::None, Some(TOKEN)),
        Err(LocalError::TokenMismatch)
    );
    assert_eq!(
        make(LocalAuthMode::BearerToken, Some("bad token")),
        Err(LocalError::TokenMismatch)
    );
}

#[test]
fn defaults_exist_only_for_registry_local_providers() {
    assert_eq!(
        default_endpoint("ollama"),
        Some("http://localhost:11434/v1")
    );
    assert_eq!(
        default_endpoint("lmstudio"),
        Some("http://localhost:1234/v1")
    );
    assert_eq!(default_endpoint("vllm"), None);
    assert_eq!(default_endpoint("llamacpp"), None);
    assert_eq!(default_endpoint("openai"), None);
}

#[test]
fn the_store_keeps_the_token_out_of_metadata_and_removes_it_with_the_record() {
    let (home, agents) = (Tmp::new("local"), Agents::new(1));
    let paths = paths(&home.0);
    let url = "http://127.0.0.1:9/v1";
    let ep = endpoint("vllm", record(url, LocalAuthMode::BearerToken, false), true);
    stored::save(&paths, &ep).unwrap();

    let listed = stored::list(&paths).unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].2, record(url, LocalAuthMode::BearerToken, false));
    let meta = serde_json::to_string(&listed[0].2).unwrap();
    assert!(
        !meta.contains(TOKEN) && meta.contains("bearer_token"),
        "{meta}"
    );

    let id = AuthProviderId::new("vllm").unwrap();
    let found = stored::selected(&paths, &id).unwrap().unwrap();
    assert_eq!(found.token().map(|t| t.as_str()), Some(TOKEN));
    assert!(!format!("{found:?}").contains(TOKEN));

    stored::remove(&paths, &id, &AccountId::default()).unwrap();
    assert!(stored::selected(&paths, &id).unwrap().is_none());
    assert!(credentials::or_session(None, &id, &paths, &agents)
        .unwrap()
        .is_none());
    let again = stored::remove(&paths, &id, &AccountId::default());
    assert!(again.is_err());
}

#[test]
fn a_tampered_record_is_refused_on_load() {
    let (home, agents) = (Tmp::new("local"), Agents::new(1));
    let paths = paths(&home.0);
    let ep = endpoint(
        "vllm",
        record("https://10.0.0.5:8000/v1", LocalAuthMode::None, true),
        false,
    );
    stored::save(&paths, &ep).unwrap();
    // The same record without its LAN flag no longer passes the policy.
    let weaker = record("https://10.0.0.5:8000/v1", LocalAuthMode::None, false);
    stored::save_raw_for_test(&paths, &ep, &weaker);
    let id = AuthProviderId::new("vllm").unwrap();
    assert!(stored::selected(&paths, &id).is_err());
    assert!(credentials::or_session(None, &id, &paths, &agents).is_err());
}

#[test]
fn planted_token_never_appears_in_any_rendering() {
    let ep = endpoint(
        "vllm",
        record("http://127.0.0.1:1/v1", LocalAuthMode::BearerToken, false),
        true,
    );
    let errors = [
        LocalError::CloudProvider,
        LocalError::EndpointRequired,
        LocalError::UrlRefused("destination address is not allowed"),
        LocalError::TokenMismatch,
        LocalError::AuthRequired,
        LocalError::TokenRejected,
        LocalError::Unreachable,
        LocalError::BadReply,
        LocalError::Cancelled,
    ];
    let mut shown = format!("{ep:?} {:?}", ep.record());
    shown.push_str(&serde_json::to_string(ep.record()).unwrap());
    shown.push_str(&format!("{:?}", AuthType::LocalEndpoint));
    for err in errors {
        shown.push_str(&format!("{err} {err:?} {}", AppError::from(err.clone())));
    }
    assert!(!shown.contains(TOKEN), "{shown}");
    assert_eq!(AuthType::LocalEndpoint.as_str(), "local_endpoint");
    assert_eq!(
        serde_json::to_string(&AuthType::LocalEndpoint).unwrap(),
        "\"local_endpoint\""
    );
}
