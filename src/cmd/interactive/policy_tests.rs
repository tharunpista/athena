//! The auth policy at the call sites: exec, interactive chat, /models, /model and the status
//! line must make the same decision, and a credential the policy does not allow is never used.
//! Mock server and mock CLI only: no network, no account, no OS keyring.

use std::collections::BTreeMap;
use std::ffi::OsString;

use serde_json::json;
use zeroize::Zeroizing;

use super::mock::{Beh, Mock};
use super::*;
use crate::auth::oauth::TokenSet;
use crate::auth::policy::{self, AuthMode, Refusal, Request};
use crate::auth::subscription::{CliAdapter, TURN_TIMEOUT};
use crate::auth::tests_subscription::{entitlement, write_mock, Behavior, Tmp};
use crate::auth::{AccountId, AuthError, AuthProviderId, TokenMetadata};
use crate::cmd::auth_subscription::Seams;
use crate::credentials::oauth::{revoke_session, save_session, OAuthRecord, SaveMode};
use crate::credentials::{policy as store, subscription as stored};

const ENV_KEY: &str = "CHUNK11-SECRET-0001";
const OAUTH_TOKEN: &str = "CHUNK11-SECRET-OAUTH-0002";
const FUTURE: u64 = 4_000_000_000;
static MODELS: [(&str, Beh); 1] = [("mock-1", Beh::Good)];
static CLI: CliAdapter = CliAdapter {
    provider: "ollama",
    binary: "mockcli",
    status_args: &["status"],
    turn_args: &["turn"],
    model_flag: Some("--model"),
    signin: Some("mockcli login"),
    models: &["mock-*"],
    known: &["mock-a"],
    login_file: None,
};

/// A home with a chat mock (the "env-key" server) and a mock official CLI. Provider `ollama`.
struct Fx {
    home: Tmp,
    bin: Tmp,
    work: Tmp,
    search: OsString,
    cancel: CancelFlag,
    chat: Mock,
    http: provider::Agents,
}

fn provider_id() -> AuthProviderId {
    AuthProviderId::new("ollama").unwrap()
}

impl Fx {
    fn new() -> Self {
        let (home, bin, work) = (
            Tmp::new("pol-home"),
            Tmp::new("pol-bin"),
            Tmp::new("pol-work"),
        );
        write_mock(&bin.0, &Behavior::Reply("cli says hi", 0));
        let search = std::env::join_paths([&bin.0]).unwrap();
        Self {
            home,
            bin,
            work,
            search,
            cancel: CancelFlag::new(),
            chat: Mock::start(&MODELS),
            http: provider::Agents::new(5),
        }
    }

    fn paths(&self) -> AppPaths {
        crate::auth::tests_local::paths(&self.home.0)
    }

    fn seams(&self) -> Seams<'_> {
        Seams {
            adapters: std::slice::from_ref(&CLI),
            workspace: &self.work.0,
            search_path: &self.search,
            cancel: &self.cancel,
            turn_timeout: TURN_TIMEOUT,
        }
    }

    fn mode(&self, mode: &AuthMode) {
        store::set(&self.paths(), "ollama", mode).unwrap();
    }

    fn subscription(&self, expires_at: Option<u64>) {
        let mut ent = entitlement();
        ent.expires_at = expires_at;
        let ids = (&provider_id(), &AccountId::default());
        stored::save_entitlement(&self.paths(), ids, &ent).unwrap();
    }

    fn oauth(&self, revoked: bool) {
        let tokens = TokenSet {
            access_token: Zeroizing::new(OAUTH_TOKEN.into()),
            refresh_token: Some(Zeroizing::new("CHUNK11-RT".into())),
            expires_at: Some(FUTURE),
            scopes: vec![],
        };
        let record = OAuthRecord {
            metadata: TokenMetadata {
                fingerprint: "fp-unkeyed".into(),
                created_at: 1,
                rotated_at: None,
                expires_at: Some(FUTURE),
                revoked: false,
            },
            scopes: vec![],
            client_id: "cid".into(),
            token_endpoint: "http://127.0.0.1:9/token".into(),
            revocation_endpoint: None,
        };
        let ids = (&provider_id(), &AccountId::default());
        save_session(&self.paths(), ids, &tokens, &record, SaveMode::New).unwrap();
        if revoked {
            revoke_session(&self.paths(), &provider_id(), &AccountId::default()).unwrap();
        }
    }

    fn requests(&self) -> usize {
        self.chat.heads().len()
    }

    fn cli_calls(&self) -> String {
        self.bin.read("calls.txt").unwrap_or_default()
    }

    fn active(&self) -> ActiveModel {
        ActiveModel {
            provider: "ollama".into(),
            model: "mock-1".into(),
            base_url: self.chat.base.clone(),
        }
    }
}

fn env_with(key: bool) -> impl Fn(&str) -> Option<String> {
    move |k| (key && k == "OLLAMA_API_KEY").then(|| ENV_KEY.to_owned())
}

/// One interactive chat turn exactly as `run()` makes it: `turn_key`, then `chat_once`.
fn chat(fx: &Fx, key: bool) -> Result<(), AppError> {
    let (paths, env) = (fx.paths(), env_with(key));
    let connect = Connect {
        providers: BTreeMap::new(),
        paths: &paths,
        http: &fx.http,
        env: &env,
        session_keys: BTreeMap::new(),
        subscription: None,
    };
    let active = fx.active();
    let resolved = turn_key(Some(&connect), &active)?;
    let target = ChatTarget {
        active: &active,
        key: resolved.key.as_ref(),
        route: resolved.route,
        account: resolved.account.as_ref(),
    };
    let (seams, tools) = (fx.seams(), json!([]));
    let chat_env = ChatEnv {
        paths: &paths,
        subscription: &seams,
        http: &fx.http,
        cancel: &fx.cancel,
        tool_schemas: &tools,
    };
    let messages = json!([{"role": "user", "content": "hi"}]);
    let broker = CredentialBroker::new();
    chat_once(&chat_env, &broker, &target, &messages, &mut |_| Ok(())).map(|_| ())
}

fn refused(result: Result<(), AppError>) -> String {
    let err = result.unwrap_err();
    let (text, debug) = (err.to_string(), format!("{err:?}"));
    for shown in [&text, &debug] {
        assert!(
            !shown.contains(ENV_KEY) && !shown.contains(OAUTH_TOKEN),
            "{shown}"
        );
    }
    text
}

/// The token is bound to the endpoint it was validated for. A model URL that is another loopback
/// server is refused by `turn_key`, and that server is never contacted.
#[test]
fn a_local_token_is_refused_for_a_model_url_other_than_its_endpoint() {
    use crate::auth::local::LocalAuthMode;
    use crate::auth::tests_local::{endpoint, record, TOKEN};
    let fx = Fx::new();
    let paths = fx.paths();
    let other = Mock::start(&MODELS);
    let bound = fx.chat.base.clone();
    let ep = endpoint(
        "ollama",
        record(&bound, LocalAuthMode::BearerToken, false),
        true,
    );
    crate::credentials::local::save(&paths, &ep).unwrap();
    let env = env_with(false);
    let connect = Connect {
        providers: BTreeMap::new(),
        paths: &paths,
        http: &fx.http,
        env: &env,
        session_keys: BTreeMap::new(),
        subscription: None,
    };

    let mut active = fx.active();
    active.base_url = other.base.clone();
    // The destination check is the broker's decision: the turn is refused there, not in `turn_key`.
    let broker = CredentialBroker::new();
    let mut err_out = Vec::new();
    let usable = turn_target(&broker, Some(&connect), Some(&active), &mut err_out).unwrap();
    assert!(
        usable.is_none(),
        "a URL other than the endpoint must be refused"
    );
    let err = String::from_utf8(err_out).unwrap();
    assert!(
        !err.contains(TOKEN) && !err.contains(&other.base) && !err.contains(&bound),
        "{err}"
    );
    assert!(other.heads().is_empty());
    assert!(fx.chat.heads().is_empty());

    // The same turn against the bound endpoint carries the token to that endpoint.
    active.base_url = bound;
    let resolved = turn_key(Some(&connect), &active).unwrap();
    assert_eq!(resolved.route, Route::Credential(AuthType::LocalEndpoint));
    assert_eq!(resolved.key.unwrap().expose(), TOKEN);
}

/// A stored key the policy forbids is neither listed as connected nor fingerprinted by `/connect`,
/// and its value never reaches the menu's output.
#[test]
fn a_policy_forbidden_stored_key_is_not_listed_or_fingerprinted() {
    const STORED: &str = "CHUNK11-FIX2-SECRET-0003";
    let fx = Fx::new();
    let paths = fx.paths();
    let key = crate::config::SecretString::new(STORED.to_owned());
    crate::credentials::save_credential_for(&paths, &provider_id(), &key).unwrap();
    let env = env_with(false);
    let connect = Connect {
        providers: BTreeMap::new(),
        paths: &paths,
        http: &fx.http,
        env: &env,
        session_keys: BTreeMap::new(),
        subscription: None,
    };

    // Under oauth_only the stored API key is forbidden: no fingerprint, no connected target.
    fx.mode(&AuthMode::OAuthOnly);
    assert_eq!(
        crate::cmd::interactive::connect::policy_fingerprint(&connect, "ollama"),
        None
    );
    let mut err = Vec::new();
    let broker = CredentialBroker::new();
    let targets =
        crate::cmd::interactive::models::targets(&broker, &connect, "list", &mut err).unwrap();
    assert!(targets.iter().all(|t| t.target.provider != "ollama"));
    assert!(!String::from_utf8_lossy(&err).contains(STORED));

    // Control: with the key allowed, the same entry is fingerprinted, and the value is not shown.
    fx.mode(&AuthMode::AnyConfigured);
    let shown = crate::cmd::interactive::connect::policy_fingerprint(&connect, "ollama");
    assert!(shown.is_some_and(|fp| !fp.contains(STORED)));
}

fn bearer_of_last_request(fx: &Fx) -> String {
    let head = fx.chat.heads().pop().unwrap().to_ascii_lowercase();
    let at = head.find("authorization: bearer ").unwrap() + "authorization: bearer ".len();
    head[at..].lines().next().unwrap().trim().to_owned()
}

#[test]
fn api_key_only_uses_the_key_and_never_the_session_or_the_cli() {
    let fx = Fx::new();
    fx.subscription(None);
    fx.oauth(false);
    fx.mode(&AuthMode::ApiKeyOnly);
    chat(&fx, true).unwrap();
    assert_eq!(fx.requests(), 1);
    assert_eq!(bearer_of_last_request(&fx), ENV_KEY.to_ascii_lowercase());
    assert!(!fx.cli_calls().contains("turn"), "{}", fx.cli_calls());
    // With the key gone the valid session and subscription are not used in its place.
    let text = refused(chat(&fx, false));
    assert!(
        text.contains("api_key_only") && text.contains("athena auth policy"),
        "{text}"
    );
    assert_eq!(fx.requests(), 1, "no second request");
    assert!(!fx.cli_calls().contains("turn"), "{}", fx.cli_calls());
    // Neither the decision nor a refusal prints a secret, in Display or Debug.
    let (id, paths) = (provider_id(), fx.paths());
    let request = Request {
        provider: &id,
        model: None,
        requested: None,
        generic_key: false,
        session_key: None,
    };
    for env in [env_with(true), env_with(false)] {
        let shown = format!("{:?}", policy::decide(&paths, &env, &request));
        assert!(
            !shown.contains(ENV_KEY) && !shown.contains(OAUTH_TOKEN),
            "{shown}"
        );
    }
}

#[test]
fn each_single_method_mode_refuses_the_other_types_even_when_valid_ones_are_stored() {
    // (mode, what is stored: subscription, session, env key)
    let table = [
        (AuthMode::OAuthOnly, (true, false, true)),
        (AuthMode::SubscriptionCliOnly, (false, true, true)),
        (AuthMode::LocalOnly, (true, true, true)),
    ];
    for (mode, (sub, oauth, key)) in table {
        let fx = Fx::new();
        if sub {
            fx.subscription(None);
        }
        if oauth {
            fx.oauth(false);
        }
        fx.mode(&mode);
        let text = refused(chat(&fx, key));
        assert!(text.contains(mode.name()), "{text}");
        assert_eq!(fx.requests(), 0, "{}", mode.name());
        assert!(!fx.cli_calls().contains("turn"), "{}", mode.name());
    }
}

#[test]
fn a_revoked_session_is_never_replaced_by_a_working_key_or_cli() {
    let fx = Fx::new();
    fx.subscription(None);
    fx.oauth(true);
    for mode in [
        AuthMode::AnyConfigured,
        AuthMode::parse("preferred", Some("oauth")).unwrap(),
        AuthMode::OAuthOnly,
    ] {
        fx.mode(&mode);
        let text = refused(chat(&fx, true));
        assert!(
            text.contains("revoked") && text.contains("athena auth"),
            "{text}"
        );
    }
    assert_eq!(fx.requests(), 0, "zero requests reached the env-key server");
    assert!(!fx.cli_calls().contains("turn"), "zero CLI invocations");
    // Only an explicit allowed set may fall back, and then only to what it names.
    fx.mode(&AuthMode::parse("preferred", Some("oauth,api_key")).unwrap());
    chat(&fx, true).unwrap();
    assert_eq!(fx.requests(), 1);
    assert!(!fx.cli_calls().contains("turn"));
}

#[test]
fn a_subscription_is_used_only_when_the_policy_chooses_it() {
    let fx = Fx::new();
    fx.subscription(None);
    fx.mode(&AuthMode::SubscriptionCliOnly);
    chat(&fx, true).unwrap();
    assert!(
        fx.cli_calls().contains("turn --model mock-1"),
        "{}",
        fx.cli_calls()
    );
    assert_eq!(
        fx.requests(),
        0,
        "the key is not used beside a chosen subscription"
    );
}

/// Runs the post-`/connect` activation against the mock CLI for provider `ollama`.
fn activate_after_connect(fx: &Fx, key: bool, active: &mut Option<ActiveModel>) -> String {
    let (paths, env) = (fx.paths(), env_with(key));
    let seams = fx.seams();
    let c = Connect {
        subscription: Some(&seams),
        ..connect_for(&paths, fx, &env)
    };
    let mut err = Vec::new();
    connect::activate_first(&CredentialBroker::new(), &c, "ollama", active, &mut err).unwrap();
    String::from_utf8(err).unwrap()
}

#[test]
fn a_connected_subscription_activates_its_first_entitled_model_for_the_session_only() {
    let fx = Fx::new();
    fx.subscription(None);
    fx.mode(&AuthMode::SubscriptionCliOnly);
    let mut active = None;
    let said = activate_after_connect(&fx, false, &mut active);
    let chosen = active.expect("a model was activated");
    assert_eq!(
        (chosen.provider.as_str(), chosen.model.as_str()),
        ("ollama", "mock-a")
    );
    assert!(said.contains("active model: ollama/mock-a"), "{said}");
    assert!(
        !fx.paths().config_file.exists(),
        "the saved default was written"
    );

    let mut kept = Some(fx.active());
    let said = activate_after_connect(&fx, false, &mut kept);
    assert_eq!(kept.unwrap().model, "mock-1", "an active model is replaced");
    assert!(said.is_empty(), "{said}");
}

#[test]
fn activation_after_connect_respects_a_policy_that_refuses_the_subscription() {
    let fx = Fx::new();
    fx.subscription(None);
    fx.mode(&AuthMode::ApiKeyOnly);
    let mut active = None;
    let said = activate_after_connect(&fx, false, &mut active);
    assert!(active.is_none(), "a refused model was activated");
    assert!(said.contains("athena:"), "{said}");
}

#[test]
fn connecting_a_subscription_never_selects_a_model_billed_to_an_api_key() {
    let fx = Fx::new();
    fx.subscription(None);
    fx.mode(&AuthMode::parse("preferred", Some("api_key,subscription")).unwrap());
    let mut active = None;
    let said = activate_after_connect(&fx, true, &mut active);
    assert!(active.is_none(), "an API-key route was activated");
    assert_eq!(said.lines().count(), 1, "{said}");
    assert!(said.contains("api_key"), "{said}");
}

#[test]
fn expired_and_unentitled_subscriptions_are_refused_with_the_matching_typed_error() {
    let fx = Fx::new();
    let paths = fx.paths();
    let env = env_with(true);
    let id = provider_id();
    let request = |model| Request {
        provider: &id,
        model: Some(model),
        requested: None,
        generic_key: false,
        session_key: None,
    };
    for mode in [
        AuthMode::AnyConfigured,
        AuthMode::SubscriptionCliOnly,
        AuthMode::parse("preferred", Some("subscription")).unwrap(),
    ] {
        fx.mode(&mode);
        fx.subscription(Some(1));
        let Err(Refusal::Auth { error, .. }) = policy::decide(&paths, &env, &request("mock-1"))
        else {
            panic!(
                "an expired subscription must be refused under {}",
                mode.name()
            )
        };
        assert_eq!(error, AuthError::Expired, "{}", mode.name());
        fx.subscription(None);
        let Err(refusal) = policy::decide(&paths, &env, &request("gpt-4o")) else {
            panic!("an unentitled model must be refused under {}", mode.name())
        };
        let Refusal::Auth { ref error, .. } = refusal else {
            panic!("typed refusal expected")
        };
        assert_eq!(*error, AuthError::UnsupportedEntitlement, "{}", mode.name());
        let text = AppError::from(refusal).to_string();
        assert!(text.contains("athena auth"), "a remediation hint: {text}");
    }
}

#[test]
fn a_cloud_provider_has_no_unauthenticated_or_local_route_in_any_mode() {
    let fx = Fx::new();
    let paths = fx.paths();
    let id = AuthProviderId::new("openai").unwrap();
    let request = Request {
        provider: &id,
        model: None,
        requested: None,
        generic_key: false,
        session_key: None,
    };
    // Even a LocalOnly entry written behind the CLI's back (the CLI refuses it) opens nothing.
    for mode in [
        AuthMode::AnyConfigured,
        AuthMode::ApiKeyOnly,
        AuthMode::OAuthOnly,
        AuthMode::SubscriptionCliOnly,
        AuthMode::LocalOnly,
        AuthMode::parse("preferred", Some("api_key,local")).unwrap(),
    ] {
        store::set(&paths, "openai", &mode).unwrap();
        let none = |_: &str| None;
        let result = policy::decide(&paths, &none, &request);
        assert!(
            matches!(
                result,
                Err(Refusal::Auth {
                    error: AuthError::NoAllowedCredential { .. },
                    ..
                })
            ),
            "{}: {result:?}",
            mode.name()
        );
    }
    // The local-endpoint route helper refuses a cloud id as well.
    let record = crate::auth::tests_local::record(
        "http://127.0.0.1:9/v1",
        crate::auth::local::LocalAuthMode::None,
        false,
    );
    let made = crate::auth::local::LocalEndpoint::new(id, AccountId::default(), record, None);
    assert!(made.is_err());
}

/// What a path decided, reduced to what every path can show: refused, or which kind of key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Outcome {
    Refused,
    Allowed { keyed: bool },
}

fn exec_outcome(fx: &Fx, key: bool) -> Outcome {
    let (paths, env) = (fx.paths(), env_with(key));
    match crate::cmd::exec::credential_for(("ollama", "mock-1"), (&paths, &env), &fx.http) {
        Ok(r) => Outcome::Allowed {
            keyed: r.key.is_some(),
        },
        Err(_) => Outcome::Refused,
    }
}

fn connect_for<'a>(
    paths: &'a AppPaths,
    fx: &'a Fx,
    env: &'a dyn Fn(&str) -> Option<String>,
) -> Connect<'a> {
    let mut providers = BTreeMap::new();
    providers.insert(
        "ollama".to_owned(),
        ProviderEntry {
            base_url: fx.chat.base.clone(),
            device_url: None,
            token_url: None,
        },
    );
    Connect {
        providers,
        paths,
        http: &fx.http,
        env,
        session_keys: BTreeMap::new(),
        subscription: None,
    }
}

fn chat_outcome(fx: &Fx, key: bool) -> Outcome {
    let (paths, env) = (fx.paths(), env_with(key));
    let c = connect_for(&paths, fx, &env);
    match turn_key(Some(&c), &fx.active()) {
        Ok(r) => Outcome::Allowed {
            keyed: r.key.is_some(),
        },
        Err(_) => Outcome::Refused,
    }
}

fn models_outcome(fx: &Fx, key: bool) -> Outcome {
    let (paths, env) = (fx.paths(), env_with(key));
    let c = connect_for(&paths, fx, &env);
    let mut err = Vec::new();
    let broker = CredentialBroker::new();
    let found = models::targets(&broker, &c, "list", &mut err).unwrap();
    // A subscription is listed by `list_subscriptions` instead of probed: allowed, no key.
    match found.iter().find(|p| p.target.provider == "ollama") {
        Some(p) => Outcome::Allowed {
            keyed: p.target.key.is_some(),
        },
        None if String::from_utf8_lossy(&err).contains("ollama") => Outcome::Refused,
        None => Outcome::Allowed { keyed: false },
    }
}

fn model_outcome(fx: &Fx, key: bool) -> Outcome {
    let (paths, env) = (fx.paths(), env_with(key));
    let c = connect_for(&paths, fx, &env);
    let (mut active, mut err) = (None, Vec::new());
    let broker = CredentialBroker::new();
    models::activate(&broker, &c, "ollama/mock-1", &mut active, &mut err).unwrap();
    if active.is_some() {
        Outcome::Allowed { keyed: key }
    } else {
        Outcome::Refused
    }
}

fn status_outcome(fx: &Fx, key: bool) -> Outcome {
    let env = env_with(key);
    let (label, _) = crate::cmd::auth::active_source("ollama", &env, &fx.paths()).unwrap();
    if label.starts_with("unavailable") || label == "none" {
        return Outcome::Refused;
    }
    let keyed = ["env:", "stored", "oauth", "local"]
        .iter()
        .any(|p| label.starts_with(p));
    Outcome::Allowed { keyed }
}

#[test]
fn exec_chat_models_model_and_refresh_make_the_same_decision() {
    // (mode, subscription, oauth, revoked oauth, env key, the decision all paths must reach)
    let any = AuthMode::AnyConfigured;
    let pref = |s: &str| AuthMode::parse("preferred", Some(s)).unwrap();
    let keyed = Outcome::Allowed { keyed: true };
    let table = [
        (AuthMode::ApiKeyOnly, (false, true, false), true, keyed),
        (
            AuthMode::ApiKeyOnly,
            (false, true, false),
            false,
            Outcome::Refused,
        ),
        (any, (false, true, true), true, Outcome::Refused),
        (AuthMode::OAuthOnly, (false, true, false), true, keyed),
        (pref("oauth,api_key"), (false, true, true), true, keyed),
        (pref("oauth"), (false, true, true), true, Outcome::Refused),
        (
            AuthMode::LocalOnly,
            (false, false, false),
            false,
            Outcome::Allowed { keyed: false },
        ),
        (
            AuthMode::LocalOnly,
            (false, false, false),
            true,
            Outcome::Refused,
        ),
        // A subscription is reached through its CLI: no key, and the key beside it is not used.
        (
            AuthMode::SubscriptionCliOnly,
            (true, false, false),
            false,
            Outcome::Allowed { keyed: false },
        ),
        (
            AuthMode::AnyConfigured,
            (true, false, false),
            true,
            Outcome::Allowed { keyed: false },
        ),
        (
            AuthMode::ApiKeyOnly,
            (true, false, false),
            false,
            Outcome::Refused,
        ),
    ];
    for (mode, (sub, oauth, revoked), key, want) in table {
        let fx = Fx::new();
        if sub {
            fx.subscription(None);
        }
        if oauth {
            fx.oauth(revoked);
        }
        fx.mode(&mode);
        let label = format!(
            "{} sub={sub} oauth={oauth} revoked={revoked} key={key}",
            mode.name()
        );
        assert_eq!(exec_outcome(&fx, key), want, "exec {label}");
        assert_eq!(chat_outcome(&fx, key), want, "chat {label}");
        assert_eq!(models_outcome(&fx, key), want, "/models {label}");
        assert_eq!(status_outcome(&fx, key), want, "status {label}");
        assert_eq!(
            model_outcome(&fx, key).is_allowed(),
            want.is_allowed(),
            "/model {label}"
        );
        assert_eq!(fx.requests(), 0, "deciding sends nothing: {label}");
    }
}

impl Outcome {
    fn is_allowed(&self) -> bool {
        matches!(self, Self::Allowed { .. })
    }
}

#[test]
fn any_configured_gives_the_baseline_answer_when_nothing_is_refused() {
    // The oracle is the pre-policy resolver: same key, same source.
    let fx = Fx::new();
    fx.oauth(false);
    fx.mode(&AuthMode::AnyConfigured);
    let (paths, id) = (fx.paths(), provider_id());
    for key in [true, false] {
        let env = env_with(key);
        let found = credentials::lookup("ollama", &env, &paths).unwrap();
        let baseline = credentials::or_session(found, &id, &paths, &fx.http)
            .unwrap()
            .map(|(_, k)| k.expose().to_owned());
        let now = crate::cmd::exec::credential_for(("ollama", "mock-1"), (&paths, &env), &fx.http)
            .unwrap()
            .key
            .map(|k| k.expose().to_owned());
        assert_eq!(now, baseline, "key={key}");
    }
}

#[test]
fn a_corrupt_policy_entry_fails_closed_and_nothing_leaks_into_the_error() {
    let fx = Fx::new();
    store::corrupt_for_test(&fx.paths(), "ollama");
    let text = refused(chat(&fx, true));
    assert!(text.contains("athena auth policy reset ollama"), "{text}");
    assert_eq!(fx.requests(), 0);
}

#[test]
fn a_turn_without_a_credential_store_is_refused() {
    let active = ActiveModel {
        provider: "ollama".into(),
        model: "m".into(),
        base_url: "http://127.0.0.1:1/v1".into(),
    };
    assert!(matches!(turn_key(None, &active), Err(AppError::Config(_))));
}

/// A fixed-key fingerprint, so audit fields are checkable as `fp-` plus 24 characters.
fn audit_key() -> crate::scanner::FingerprintKey {
    crate::scanner::FingerprintKey::from_material(&[7u8; 32])
}

/// Binds the `ollama` local endpoint to `bound`, then returns a connect context for `providers`.
fn bound_endpoint_connect<'a>(
    fx: &'a Fx,
    paths: &'a crate::config::AppPaths,
    env: &'a dyn Fn(&str) -> Option<String>,
    providers: BTreeMap<String, crate::config::ProviderEntry>,
) -> Connect<'a> {
    use crate::auth::local::LocalAuthMode;
    use crate::auth::tests_local::{endpoint, record};
    let ep = endpoint(
        "ollama",
        record(&fx.chat.base, LocalAuthMode::BearerToken, false),
        true,
    );
    crate::credentials::local::save(paths, &ep).unwrap();
    Connect {
        providers,
        paths,
        http: &fx.http,
        env,
        session_keys: BTreeMap::new(),
        subscription: None,
    }
}

#[test]
fn an_interactive_turn_denial_is_audited_with_its_fingerprint_and_no_secret() {
    use crate::auth::tests_local::TOKEN;
    let fx = Fx::new();
    let paths = fx.paths();
    let other = Mock::start(&MODELS);
    let env = env_with(false);
    let connect = bound_endpoint_connect(&fx, &paths, &env, BTreeMap::new());
    let mut active = fx.active();
    active.base_url = other.base.clone();
    let broker = CredentialBroker::new().with_fingerprint_key(audit_key());
    let mut err = Vec::new();
    let usable = turn_target(&broker, Some(&connect), Some(&active), &mut err).unwrap();
    assert!(usable.is_none(), "a foreign URL must be refused");

    let audit = broker.audit();
    let denial = audit
        .iter()
        .find(|r| r.action == "denied" && r.purpose == "turn")
        .expect("the refused turn is audited");
    assert_eq!(denial.provider, "ollama");
    assert_eq!(denial.auth_type, "local_endpoint");
    assert_eq!(denial.account_id, "none");
    assert!(denial.cred_fingerprint.starts_with("fp-") && denial.cred_fingerprint.len() == 27);
    let shown = format!("{audit:?} {}", String::from_utf8_lossy(&err));
    assert!(!shown.contains(TOKEN), "{shown}");
    assert!(fx.chat.heads().is_empty() && other.heads().is_empty());
}

#[test]
fn an_interactive_refresh_refusal_is_audited_and_lists_nothing() {
    let fx = Fx::new();
    let paths = fx.paths();
    let other = Mock::start(&MODELS);
    let env = env_with(false);
    let providers = BTreeMap::from([(
        "ollama".to_owned(),
        crate::config::ProviderEntry {
            base_url: other.base.clone(),
            device_url: None,
            token_url: None,
        },
    )]);
    let connect = bound_endpoint_connect(&fx, &paths, &env, providers);
    let broker = CredentialBroker::new().with_fingerprint_key(audit_key());
    let mut err = Vec::new();
    let found = models::targets(&broker, &connect, "refresh", &mut err).unwrap();
    assert!(found.is_empty(), "a refused provider is not probed");
    let denial = broker
        .audit()
        .into_iter()
        .find(|r| r.action == "denied" && r.purpose == "refresh")
        .expect("the refused refresh is audited");
    assert_eq!(denial.provider, "ollama");
    assert!(denial.cred_fingerprint.starts_with("fp-"));
    assert!(!String::from_utf8_lossy(&err).contains(crate::auth::tests_local::TOKEN));
}

#[test]
fn an_interactive_probe_runs_under_a_lease_that_is_audited_and_released() {
    let fx = Fx::new();
    let paths = fx.paths();
    let env = env_with(false);
    // Keyless and loopback: the probe goes unauthenticated, so the lease carries no key.
    let providers = BTreeMap::from([(
        "ollama".to_owned(),
        crate::config::ProviderEntry {
            base_url: fx.chat.base.clone(),
            device_url: None,
            token_url: None,
        },
    )]);
    let connect = Connect {
        providers,
        paths: &paths,
        http: &fx.http,
        env: &env,
        session_keys: BTreeMap::new(),
        subscription: None,
    };
    let broker = CredentialBroker::new().with_fingerprint_key(audit_key());
    let mut err = Vec::new();
    let probes = models::targets(&broker, &connect, "verify", &mut err).unwrap();
    assert_eq!(probes.len(), 1, "{}", String::from_utf8_lossy(&err));
    let seen =
        models::under_lease(&broker, &probes[0], "verify", |t| Ok(t.provider.clone())).unwrap();
    assert_eq!(seen, "ollama");
    let audit = broker.audit();
    let minted = audit
        .iter()
        .find(|r| r.action == "minted" && r.purpose == "verify")
        .expect("the probe's lease is audited");
    assert_eq!(minted.auth_type, "none");
    assert!(audit
        .iter()
        .any(|r| r.action == "released" && r.purpose == "verify"));
}
