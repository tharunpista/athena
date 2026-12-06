//! Auth policy: which credential type may serve a provider, and the one decision every path makes
//! before any credential is read or any adapter is used. Fail closed: a method is selected only
//! when the policy allows it, and a credential that is revoked, expired, unentitled or unreadable
//! is refused, never replaced by another method the policy did not name.

use serde::{Deserialize, Serialize};

use super::oauth::{session_bearer, Ctx};
use super::{AccountId, AuthError, AuthProviderId, AuthStatus, AuthType};
use crate::cancel::CancelFlag;
use crate::catalog::scan;
use crate::config::{AppPaths, Env, SecretString};
use crate::credentials::{self, policy as store, Store};
use crate::error::AppError;
use crate::provider::{self, Agents};

/// Which credential types may serve a provider.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthMode {
    /// Every method, in the baseline precedence; a stored credential that is unusable refuses.
    AnyConfigured,
    ApiKeyOnly,
    OAuthOnly,
    SubscriptionCliOnly,
    LocalOnly,
    /// Only the methods in `allowed`, tried in `order`; the sole mode that falls back.
    PreferredWithAllowedSet {
        order: Vec<AuthType>,
        allowed: Vec<AuthType>,
    },
}

/// The baseline precedence of `AnyConfigured`: a selected subscription, a selected local endpoint,
/// the API key (session, env, stored), then the OAuth session.
const BASELINE: [AuthType; 4] = [
    AuthType::CliSubscription,
    AuthType::LocalEndpoint,
    AuthType::ApiKey,
    AuthType::OAuth2,
];

const MODE_NAMES: &str =
    "any_configured, api_key_only, oauth_only, subscription_cli_only, local_only or preferred";
const METHOD_NAMES: &str = "api_key, oauth, subscription or local";

impl AuthMode {
    /// `preferred api_key,oauth2` for a set, the plain name otherwise. Names no credential.
    pub fn describe(&self) -> String {
        match self {
            Self::PreferredWithAllowedSet { .. } => {
                let order: Vec<&str> = self.ordered().iter().map(|m| m.as_str()).collect();
                format!("preferred {}", order.join(","))
            }
            other => other.name().to_owned(),
        }
    }

    pub fn name(&self) -> &'static str {
        match self {
            Self::AnyConfigured => "any_configured",
            Self::ApiKeyOnly => "api_key_only",
            Self::OAuthOnly => "oauth_only",
            Self::SubscriptionCliOnly => "subscription_cli_only",
            Self::LocalOnly => "local_only",
            Self::PreferredWithAllowedSet { .. } => "preferred",
        }
    }

    /// The methods this mode allows, most preferred first.
    fn ordered(&self) -> Vec<AuthType> {
        match self {
            Self::AnyConfigured => BASELINE.to_vec(),
            Self::ApiKeyOnly => vec![AuthType::ApiKey],
            Self::OAuthOnly => vec![AuthType::OAuth2],
            Self::SubscriptionCliOnly => vec![AuthType::CliSubscription],
            Self::LocalOnly => vec![AuthType::LocalEndpoint],
            Self::PreferredWithAllowedSet { order, allowed } => {
                let mut kept: Vec<AuthType> = Vec::new();
                for m in order.iter().filter(|m| allowed.contains(m)) {
                    if !kept.contains(m) {
                        kept.push(*m);
                    }
                }
                kept
            }
        }
    }

    /// Parses the fixed mode names. Input is never echoed: the errors are fixed text.
    pub fn parse(mode: &str, allow: Option<&str>) -> Result<Self, AppError> {
        let usage = |text: String| AppError::Usage(text);
        if mode != "preferred" && allow.is_some() {
            return Err(usage(
                "--allow is only valid with the preferred mode".into(),
            ));
        }
        match mode {
            "any_configured" => Ok(Self::AnyConfigured),
            "api_key_only" => Ok(Self::ApiKeyOnly),
            "oauth_only" => Ok(Self::OAuthOnly),
            "subscription_cli_only" => Ok(Self::SubscriptionCliOnly),
            "local_only" => Ok(Self::LocalOnly),
            "preferred" => {
                let list =
                    allow.ok_or_else(|| usage("preferred needs --allow <methods>".into()))?;
                let methods = list
                    .split(',')
                    .map(|name| parse_method(name.trim()))
                    .collect::<Option<Vec<_>>>()
                    .filter(|m| !m.is_empty())
                    .ok_or_else(|| {
                        usage(format!("unknown method in --allow: use {METHOD_NAMES}"))
                    })?;
                Ok(Self::PreferredWithAllowedSet {
                    order: methods.clone(),
                    allowed: methods,
                })
            }
            _ => Err(usage(format!("unknown auth mode: use {MODE_NAMES}"))),
        }
    }

    /// `LocalOnly` has no credential to offer a cloud provider, so it is refused when set.
    pub fn validate_for(&self, provider: &str) -> Result<(), AppError> {
        let cloud = provider == store::GLOBAL || provider::is_cloud_provider(provider);
        if cloud && self.ordered() == [AuthType::LocalEndpoint] {
            return Err(AppError::Usage(
                "local_only is not valid for a cloud provider: it has no local endpoint".into(),
            ));
        }
        Ok(())
    }
}

fn parse_method(name: &str) -> Option<AuthType> {
    match name {
        "api_key" => Some(AuthType::ApiKey),
        "oauth" | "oauth2" => Some(AuthType::OAuth2),
        "subscription" | "cli_subscription" => Some(AuthType::CliSubscription),
        "local" | "local_endpoint" => Some(AuthType::LocalEndpoint),
        _ => None,
    }
}

/// The methods whose secret goes to the provider's own URL (which a connected local endpoint
/// replaces); a subscription goes through its CLI and a local endpoint is that URL.
fn uses_provider_url(method: AuthType) -> bool {
    matches!(method, AuthType::ApiKey | AuthType::OAuth2)
}

/// What the decision selected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Route {
    Credential(AuthType),
    /// A local runtime with no credential at all; never offered for a cloud provider.
    Unauthenticated,
}

/// One credential type's standing: `None` absent, `Ok` usable, `Err` present but refused.
pub type Slot = Option<Result<(), AuthError>>;

/// What is stored for one provider, by type. Metadata only: no secret is held or read.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Candidates {
    pub api_key: Slot,
    pub oauth: Slot,
    pub subscription: Slot,
    pub local: Slot,
}

impl Candidates {
    fn slot(&self, method: AuthType) -> &Slot {
        match method {
            AuthType::ApiKey => &self.api_key,
            AuthType::OAuth2 => &self.oauth,
            AuthType::CliSubscription => &self.subscription,
            AuthType::LocalEndpoint => &self.local,
        }
    }

    fn any_present(&self) -> bool {
        BASELINE.iter().any(|m| self.slot(*m).is_some())
    }
}

/// The pure decision: one method (or the unauthenticated local route) or a typed error.
/// `requested` narrows the allowed set to that one method. `cloud` providers never get the local
/// method nor an unauthenticated route.
pub fn evaluate(
    (provider, cloud): (&AuthProviderId, bool),
    mode: &AuthMode,
    requested: Option<AuthType>,
    c: &Candidates,
) -> Result<Route, AuthError> {
    let name = mode.name();
    let mut permitted = mode.ordered();
    if cloud {
        permitted.retain(|m| *m != AuthType::LocalEndpoint);
    }
    if let Some(only) = requested {
        permitted.retain(|m| *m == only);
    }
    let denied = |method| AuthError::PolicyDenied {
        provider: provider.clone(),
        mode: name,
        method,
    };
    // With no explicit set, no stored credential that is refused may be passed over for another.
    if *mode == AuthMode::AnyConfigured {
        let refused = BASELINE
            .iter()
            .find_map(|m| c.slot(*m).as_ref().and_then(|s| s.as_ref().err()));
        if let Some(error) = refused {
            return Err(error.clone());
        }
    }
    let mut first_refusal = None;
    for method in &permitted {
        match c.slot(*method) {
            None => {}
            Some(Ok(())) if uses_provider_url(*method) && c.local.is_some() => {
                // A selected endpoint replaces the provider's URL, so a key or token chosen here
                // would be sent to it: only the local route may win, and only when it is allowed.
                return match (permitted.contains(&AuthType::LocalEndpoint), &c.local) {
                    (true, Some(Ok(()))) => Ok(Route::Credential(AuthType::LocalEndpoint)),
                    (true, Some(Err(error))) => Err(error.clone()),
                    _ => Err(denied(AuthType::LocalEndpoint)),
                };
            }
            Some(Ok(())) => return Ok(Route::Credential(*method)),
            Some(Err(error)) => {
                first_refusal.get_or_insert(error);
            }
        }
    }
    if let Some(error) = first_refusal {
        return Err(error.clone());
    }
    // Only a registered local runtime may run with no credential; an unknown id never does.
    let runtime = provider::is_local_runtime(provider.as_str());
    if !cloud && runtime && permitted.contains(&AuthType::LocalEndpoint) && !c.any_present() {
        return Ok(Route::Unauthenticated);
    }
    match BASELINE
        .iter()
        .find(|m| !permitted.contains(m) && c.slot(**m).is_some())
    {
        Some(method) => Err(denied(*method)),
        None => Err(AuthError::NoAllowedCredential {
            provider: provider.clone(),
            mode: name,
        }),
    }
}

/// What to decide: the provider, the model when one is known, and where a key may come from.
pub struct Request<'a> {
    pub provider: &'a AuthProviderId,
    pub model: Option<&'a str>,
    pub requested: Option<AuthType>,
    /// `exec -m provider/model` may use `ATHENA_API_KEY`; no other path does.
    pub generic_key: bool,
    /// A key entered in this interactive session and not yet saved.
    pub session_key: Option<&'a SecretString>,
}

#[derive(Debug)]
pub struct Decision {
    pub route: Route,
    pub mode: AuthMode,
    /// The env variable that supplies the API key, when it is the one in use.
    pub env_var: Option<String>,
    /// Credential types that exist for the provider and were not used.
    pub ignored: Vec<AuthType>,
    /// Refused methods a preferred policy passed over to reach `route`, with the reason.
    pub fallback: Vec<(AuthType, AuthError)>,
}

/// A refusal: a typed policy or credential error, or an I/O failure while reading the vault.
#[derive(Debug)]
pub enum Refusal {
    Auth {
        error: AuthError,
        mode: &'static str,
        provider: AuthProviderId,
    },
    Other(AppError),
}

impl From<AppError> for Refusal {
    fn from(err: AppError) -> Self {
        Self::Other(err)
    }
}

/// The fixed command that renews a refused credential. Names no key, token or path.
pub fn remedy(provider: &AuthProviderId) -> String {
    format!(
        "renew it with `athena auth login {provider}`, `athena auth oauth login {provider} <account> ...` \
         or `athena auth subscription connect {provider} <account>`, or change the policy with \
         `athena auth policy set {provider} <mode>` (a damaged policy: \
         `athena auth policy reset {provider}`)"
    )
}

impl From<Refusal> for AppError {
    fn from(refusal: Refusal) -> Self {
        match refusal {
            Refusal::Other(err) => err,
            Refusal::Auth {
                error, provider, ..
            } => match error {
                AuthError::PolicyDenied { .. } | AuthError::NoAllowedCredential { .. } => {
                    Self::Config(error.to_string())
                }
                other => Self::Config(format!("{other}: {}", remedy(&provider))),
            },
        }
    }
}

/// Reads the standing of every credential type for the provider from one vault snapshot.
/// Metadata only: no secret is read out, no token refreshed, no CLI started and no request sent.
/// Also the env variable that would supply the API key.
fn gather(map: &Store, env: Env, req: &Request, now: u64) -> (Candidates, Option<String>) {
    let provider = req.provider;
    let stored = credentials::api_key_status(map, provider, now);
    let generic = req
        .generic_key
        .then(|| env(credentials::GENERIC_KEY_VAR).filter(|v| !v.is_empty()))
        .flatten()
        .map(|_| credentials::GENERIC_KEY_VAR.to_owned());
    let env_var = credentials::env_var_for(provider.as_str(), env).or(generic);
    let (api_key, env_var) = match (req.session_key, stored, env_var) {
        (Some(_), _, _) => (Some(Ok(())), None),
        (None, Some(Err(error)), _) => (Some(Err(error)), None),
        (None, stored, var) => ((stored.is_some() || var.is_some()).then_some(Ok(())), var),
    };
    let candidates = Candidates {
        api_key,
        oauth: oauth_slot(map, provider, now),
        subscription: subscription_slot(map, provider, req.model, now),
        local: match credentials::local::selected_in(map, provider) {
            Ok(found) => found.map(|_| Ok(())),
            Err(_) => Some(Err(AuthError::CorruptMetadata)),
        },
    };
    (candidates, env_var)
}

fn oauth_slot(map: &Store, provider: &AuthProviderId, now: u64) -> Slot {
    let session = match credentials::oauth::selected_in(map, provider) {
        Ok(found) => found?,
        Err(error) => return Some(Err(error)),
    };
    let meta = &session.record.metadata;
    Some(if meta.revoked || session.access_token.is_none() {
        Err(AuthError::Revoked)
    } else if meta.expires_at.is_some_and(|t| t <= now) && session.refresh_token.is_none() {
        Err(AuthError::Expired)
    } else {
        Ok(())
    })
}

fn subscription_slot(
    map: &Store,
    provider: &AuthProviderId,
    model: Option<&str>,
    now: u64,
) -> Slot {
    let entitlement = match credentials::subscription::selected_in(map, provider) {
        Ok(found) => found?.1,
        Err(error) => return Some(Err(error)),
    };
    Some(match model {
        Some(model) => entitlement.authorize(model, now),
        None => match entitlement.status_at(now) {
            AuthStatus::Revoked => Err(AuthError::Revoked),
            AuthStatus::Expired => Err(AuthError::Expired),
            AuthStatus::Unverified => Ok(()),
        },
    })
}

/// The provider's override, else the global default, else the built-in default.
fn effective_mode(
    map: &Store,
    provider: &AuthProviderId,
    c: &Candidates,
) -> Result<AuthMode, Refusal> {
    for name in [provider.as_str(), store::GLOBAL] {
        match store::get_in(map, name) {
            Some(Ok(mode)) => return Ok(mode),
            Some(Err(error)) => {
                return Err(Refusal::Auth {
                    error,
                    mode: "unreadable",
                    provider: provider.clone(),
                })
            }
            None => {}
        }
    }
    Ok(default_mode(provider, c.local.is_some()))
}

/// What applies when nothing is stored: a local runtime (ollama, lmstudio, vllm, llamacpp) or a
/// provider with a connected endpoint is `LocalOnly`; every other provider is `AnyConfigured`.
pub fn default_mode(provider: &AuthProviderId, has_endpoint: bool) -> AuthMode {
    let name = provider.as_str();
    let local = !provider::is_cloud_provider(name)
        && (provider::local_default_url(name).is_some()
            || matches!(name, "vllm" | "llamacpp")
            || has_endpoint);
    if local {
        AuthMode::LocalOnly
    } else {
        AuthMode::AnyConfigured
    }
}

/// The one decision: reads credential metadata and the policy, evaluates, and returns the single
/// method to use. Every path calls this before it looks up a credential or starts an adapter.
pub fn decide(paths: &AppPaths, env: Env, req: &Request) -> Result<Decision, Refusal> {
    let now = credentials::unix_now().map_err(AppError::from)?;
    let map = credentials::snapshot(paths)?;
    let (candidates, env_var) = gather(&map, env, req, now);
    let provider = req.provider;
    let cloud = provider::is_cloud_provider(provider.as_str());
    let mode = effective_mode(&map, provider, &candidates)?;
    let route =
        evaluate((provider, cloud), &mode, req.requested, &candidates).map_err(|error| {
            Refusal::Auth {
                error,
                mode: mode.name(),
                provider: provider.clone(),
            }
        })?;
    let ignored = BASELINE
        .iter()
        .filter(|m| candidates.slot(**m).is_some() && route != Route::Credential(**m))
        .copied()
        .collect();
    let env_var = env_var.filter(|_| route == Route::Credential(AuthType::ApiKey));
    let fallback = fallbacks(&mode, &candidates, route);
    Ok(Decision {
        route,
        mode,
        env_var,
        ignored,
        fallback,
    })
}

/// The refused methods a preferred policy passed over on the way to `route`. Other modes never
/// fall back, so they always get none.
fn fallbacks(mode: &AuthMode, c: &Candidates, route: Route) -> Vec<(AuthType, AuthError)> {
    if !matches!(mode, AuthMode::PreferredWithAllowedSet { .. }) {
        return Vec::new();
    }
    let chosen = match route {
        Route::Credential(method) => Some(method),
        Route::Unauthenticated => None,
    };
    mode.ordered()
        .into_iter()
        .take_while(|m| Some(*m) != chosen)
        .filter_map(|m| match c.slot(m) {
            Some(Err(error)) => Some((m, error.clone())),
            _ => None,
        })
        .collect()
}

/// The validated URL of a selected local endpoint, and its LAN flag: the only destination its
/// token may reach.
#[derive(Debug)]
pub struct BoundEndpoint {
    pub base_url: String,
    pub allow_non_loopback: bool,
}

/// The decision and, for the selected method only, its key. Nothing else is read or refreshed.
pub struct Resolved {
    pub route: Route,
    /// The account the route was selected for, when the route has accounts (OAuth, subscription).
    pub account: Option<AccountId>,
    pub key: Option<SecretString>,
    /// Set for a local-endpoint route, the one whose token `key` is.
    pub endpoint: Option<BoundEndpoint>,
    /// Refused methods a preferred policy skipped to reach `route`; see `fallback_notices`.
    pub fallback: Vec<(AuthType, AuthError)>,
}

impl Resolved {
    /// One line per skipped method: its reason and the method used instead. Names no secret.
    pub fn fallback_notices(&self) -> Vec<String> {
        let chosen = match self.route {
            Route::Credential(method) => method.as_str(),
            Route::Unauthenticated => "no credential",
        };
        self.fallback
            .iter()
            .map(|(method, error)| {
                format!(
                    "athena: {} is unusable ({error}); using {chosen}, which the policy allows",
                    method.as_str()
                )
            })
            .collect()
    }

    /// Refuses a request whose URL is not the endpoint this decision's token was read for. A
    /// different URL, or one the transport would not check as that endpoint, is never contacted.
    /// Other routes have no token bound to a URL, so any URL passes.
    pub fn check_destination(&self, provider: &str, base_url: &str) -> Result<(), AppError> {
        if self.route != Route::Credential(AuthType::LocalEndpoint) {
            return Ok(());
        }
        let refused = || {
            AppError::Config(format!(
                "the connected local endpoint for `{provider}` does not match this request's URL: \
                 reconnect it with `athena auth local`"
            ))
        };
        let bound = self.endpoint.as_ref().ok_or_else(refused)?;
        let same_url = base_url.trim_end_matches('/') == bound.base_url.trim_end_matches('/');
        let same_policy = provider::local_endpoint_flag(base_url) == Some(bound.allow_non_loopback);
        if same_url && same_policy {
            Ok(())
        } else {
            Err(refused())
        }
    }
}

/// `decide`, then the secret of the chosen method alone: the OAuth session is refreshed only when
/// it was chosen, and a subscription or an unauthenticated route has no key at all.
pub fn resolve(
    paths: &AppPaths,
    env: Env,
    agents: &Agents,
    req: &Request,
) -> Result<Resolved, AppError> {
    let decision = decide(paths, env, req)?;
    let (route, fallback) = (decision.route, decision.fallback);
    let provider = req.provider;
    let mut endpoint = None;
    let mut account = None;
    let key = match route {
        Route::Credential(AuthType::ApiKey) => {
            let found = match req.session_key {
                Some(key) => Some(SecretString::new(key.expose().to_owned())),
                None if req.generic_key => {
                    credentials::lookup_for_exec(provider.as_str(), env, paths)?.map(|(_, k)| k)
                }
                None => credentials::lookup_for(provider, env, paths)?.map(|(_, k)| k),
            };
            Some(found.ok_or(AuthError::MissingCredential)?)
        }
        Route::Credential(AuthType::OAuth2) => {
            let fp = scan::fp_key(&paths.athena_home);
            let cancel = CancelFlag::new();
            let ctx = Ctx {
                agents,
                paths,
                fp: &fp,
                cancel: &cancel,
            };
            account = credentials::oauth::selected_session(paths, provider)?;
            Some(session_bearer(&ctx, provider)?.ok_or(AuthError::MissingCredential)?)
        }
        Route::Credential(AuthType::LocalEndpoint) => {
            // The endpoint was validated when it was loaded (`LocalEndpoint::new`), so its URL and
            // token come from one checked record.
            let found = credentials::local::selected(paths, provider)?
                .ok_or(AuthError::MissingCredential)?;
            let record = found.record();
            endpoint = Some(BoundEndpoint {
                base_url: record.base_url.clone(),
                allow_non_loopback: record.allow_non_loopback,
            });
            found.token().map(|t| SecretString::new(String::clone(t)))
        }
        Route::Credential(AuthType::CliSubscription) => {
            account = credentials::subscription::selected(paths, provider)?.map(|(id, _)| id);
            None
        }
        Route::Unauthenticated => None,
    };
    Ok(Resolved {
        route,
        account,
        key,
        endpoint,
        fallback,
    })
}
