//! HTTP transport: SSRF-guarded agents, registry-driven auth, error classification and retry.

use std::io::Read;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use super::errors::{
    auth_rejected_error, classify_http, classify_transport, parse_retry_after, retry,
    sleep_unless_cancelled, ErrorKind, ProviderError, RetryPolicy, DEFAULT_RETRY,
};
use super::registry::{self, AuthScheme};
use super::ssrf::{self, looks_like_html};
use crate::cancel::CancelFlag;
use crate::config::SecretString;
use crate::error::AppError;

/// Tests assert on the first failure, so they get a single attempt unless they ask otherwise.
#[cfg(test)]
const DEFAULT_POLICY: RetryPolicy = RetryPolicy {
    max_attempts: 1,
    ..DEFAULT_RETRY
};
#[cfg(not(test))]
const DEFAULT_POLICY: RetryPolicy = DEFAULT_RETRY;

/// One guarded agent per trust level: loopback is reachable only through `local`.
pub struct Agents {
    remote: ureq::Agent,
    local: ureq::Agent,
    /// Connected local endpoints: loopback only.
    endpoint: ureq::Agent,
    /// Connected local endpoints that were allowed off loopback (`--allow-lan`).
    endpoint_lan: ureq::Agent,
}

impl Agents {
    pub fn new(timeout_secs: u64) -> Self {
        Self::with_timeout(Duration::from_secs(timeout_secs))
    }

    pub fn with_timeout(timeout: Duration) -> Self {
        Self {
            remote: build_guarded_agent_for(timeout, false),
            local: build_guarded_agent_for(timeout, true),
            endpoint: build_agent(
                timeout,
                ssrf::GuardedResolver::for_endpoint(ssrf::SystemResolver, false),
            ),
            endpoint_lan: build_agent(
                timeout,
                ssrf::GuardedResolver::for_endpoint(ssrf::SystemResolver, true),
            ),
        }
    }

    /// Loopback is allowed for local (ollama, lmstudio) and custom providers only. A connected
    /// local endpoint goes through its own policy instead. Fails when the URL is not allowed,
    /// before any request exists.
    pub fn route<'a>(
        &'a self,
        provider: &'a str,
        base_url: &'a str,
    ) -> Result<Route<'a>, AppError> {
        match ssrf::local_endpoint_flag(base_url) {
            Some(allow_non_loopback) => self.local_route(provider, base_url, allow_non_loopback),
            None => Route::new(self.for_provider(provider), provider, base_url),
        }
    }

    /// A route to a local endpoint: the endpoint URL policy and an agent whose resolver enforces
    /// it at connect time. A cloud provider id never gets one.
    pub fn local_route<'a>(
        &'a self,
        provider: &'a str,
        base_url: &'a str,
        allow_non_loopback: bool,
    ) -> Result<Route<'a>, AppError> {
        if registry::find(provider).is_some_and(|d| !d.is_local()) {
            return Err(AppError::Config(format!(
                "`{provider}` is a cloud provider and cannot use a local endpoint"
            )));
        }
        ssrf::validate_local_endpoint_url(base_url, allow_non_loopback).map_err(|why| {
            AppError::Config(format!("endpoint for `{provider}` is not allowed: {why}"))
        })?;
        let agent = if allow_non_loopback {
            &self.endpoint_lan
        } else {
            &self.endpoint
        };
        Ok(Route::build(agent, provider, base_url))
    }

    pub fn for_provider(&self, id: &str) -> &ureq::Agent {
        if registry::allows_loopback(id) {
            &self.local
        } else {
            &self.remote
        }
    }
}

/// Redirects are refused so a key is never forwarded to another host. The checked resolver
/// answer is the only address list the socket may use, so a rebinding DNS reply cannot reach a
/// blocked address. Loopback is allowed only when `allow_loopback`. TLS certificate validation
/// stays on (ureq's default); never configure it off here.
#[cfg(test)]
pub fn build_guarded_agent(timeout_secs: u64, allow_loopback: bool) -> ureq::Agent {
    build_guarded_agent_for(Duration::from_secs(timeout_secs), allow_loopback)
}

fn build_guarded_agent_for(timeout: Duration, allow_loopback: bool) -> ureq::Agent {
    build_agent(
        timeout,
        ssrf::GuardedResolver::new(ssrf::SystemResolver, allow_loopback),
    )
}

fn build_agent(timeout: Duration, resolver: impl ureq::Resolver + 'static) -> ureq::Agent {
    ureq::AgentBuilder::new()
        .resolver(resolver)
        .timeout_connect(timeout)
        .timeout_read(timeout)
        .timeout_write(timeout)
        .redirects(0)
        .build()
}

/// The credential header(s) the provider's registry entry asks for; Bearer when it has none.
pub(super) fn auth_headers(provider: &str, key: &str) -> Vec<(&'static str, String)> {
    let def = registry::find(provider);
    let mut headers = match def.map(|d| d.auth) {
        Some(AuthScheme::ApiKeyHeader(name)) => vec![(name, key.to_owned())],
        _ => vec![("Authorization", format!("Bearer {key}"))],
    };
    if let Some((name, value)) = def.and_then(|d| d.api_version_header) {
        headers.push((name, value.to_owned()));
    }
    headers
}

pub(super) fn is_timeout(err: &(dyn std::error::Error + 'static)) -> bool {
    err.downcast_ref::<std::io::Error>().is_some_and(|e| {
        matches!(
            e.kind(),
            std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
        )
    })
}

/// Fixed category plus the status code; never the response body, headers or URL.
fn status_failure(
    code: u16,
    retry_after: Option<Duration>,
    api_code: Option<&str>,
    provider: &str,
) -> ProviderError {
    let hint = match code {
        404 => ": check base_url and the model name",
        300..=399 => "; redirects are refused: check base_url",
        _ => "",
    };
    let retired = matches!(api_code, Some("model_not_found" | "model_deprecated"));
    let unsupported = matches!(
        api_code,
        Some("unsupported_model" | "unsupported_parameter" | "unsupported_value" | "invalid_model")
    );
    let kind = classify_http(code, api_code);
    let err = if kind == ErrorKind::AuthRejected {
        auth_rejected_error(code, provider)
    } else {
        ProviderError::new(kind, &format!("HTTP {code}{hint}"))
    };
    err.retry_after(retry_after)
        .with_status(code, retired)
        .with_unsupported_hint(unsupported)
}

fn transport_failure(t: &ureq::Transport) -> ProviderError {
    let source = std::error::Error::source(t);
    let blocked = source
        .and_then(|e| e.downcast_ref::<std::io::Error>())
        .is_some_and(|e| e.kind() == std::io::ErrorKind::PermissionDenied);
    if blocked {
        return ProviderError::new(
            ErrorKind::InvalidProviderUrl,
            "destination address is not allowed",
        );
    }
    let timed_out = source.is_some_and(is_timeout);
    let kind = classify_transport(t.kind(), timed_out);
    // ureq words its TLS failures "tls connection ..."; a plain TCP failure is "Connect error".
    let tls = t.message().is_some_and(|m| m.starts_with("tls "));
    let what = match t.kind() {
        _ if timed_out => String::new(),
        ureq::ErrorKind::Dns => "could not resolve the host (DNS)".to_owned(),
        ureq::ErrorKind::ConnectionFailed if tls => "TLS handshake failed".to_owned(),
        ureq::ErrorKind::ConnectionFailed => "could not connect to the host".to_owned(),
        other => format!("{other:?}"),
    };
    let err = ProviderError::new(kind, &what);
    // Decision: refused connects and DNS failures fail on the first attempt (no ~11s backoff).
    match t.kind() {
        ureq::ErrorKind::Dns | ureq::ErrorKind::ConnectionFailed if !timed_out => err.no_retry(),
        _ => err,
    }
}

const MAX_ERROR_BODY: usize = 8 * 1024;
const ERROR_BODY_WAIT: Duration = Duration::from_secs(30);

/// Reads one response body under three bounds at once: a byte cap, an overall deadline and the
/// cancel flag. Each read checks all of them, so a server trickling bytes cannot hold a call open
/// past its deadline (one socket read may still block up to the agent's read timeout).
pub(super) struct GuardedRead<R> {
    inner: R,
    cancel: CancelFlag,
    deadline: std::time::Instant,
    left: usize,
}

impl<R: Read> GuardedRead<R> {
    pub(super) fn new(inner: R, cancel: &CancelFlag, within: Duration, max: usize) -> Self {
        Self {
            inner,
            cancel: cancel.clone(),
            deadline: std::time::Instant::now() + within,
            left: max,
        }
    }
}

impl<R: Read> Read for GuardedRead<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        use std::io::{Error, ErrorKind};
        if self.cancel.is_cancelled() {
            return Err(Error::other("cancelled"));
        }
        if std::time::Instant::now() >= self.deadline {
            return Err(Error::new(ErrorKind::TimedOut, "stream deadline"));
        }
        if self.left == 0 {
            return Err(Error::new(ErrorKind::InvalidData, "stream size limit"));
        }
        let want = buf.len().min(self.left);
        let n = self.inner.read(&mut buf[..want])?;
        self.left -= n;
        Ok(n)
    }
}

/// The `error.code` (or `error.type`) string of a JSON error body. Only this field is kept; the
/// body itself is never shown.
fn error_code(response: ureq::Response, cancel: &CancelFlag) -> Option<String> {
    let body = GuardedRead::new(
        response.into_reader(),
        cancel,
        ERROR_BODY_WAIT,
        MAX_ERROR_BODY,
    );
    let json: serde_json::Value = serde_json::from_reader(body).ok()?;
    let error = json.get("error")?;
    ["code", "type"]
        .iter()
        .find_map(|k| error.get(k)?.as_str())
        .map(str::to_owned)
}

fn classify_error(err: ureq::Error, provider: &str, cancel: &CancelFlag) -> ProviderError {
    match err {
        ureq::Error::Status(code, response) => {
            let after = response.header("retry-after").and_then(parse_retry_after);
            let api_code = error_code(response, cancel);
            status_failure(code, after, api_code.as_deref(), provider)
        }
        ureq::Error::Transport(t) => transport_failure(&t),
    }
}

const WEB_PAGE_MESSAGE: &str = "endpoint returned a web page, not an API response; base_url should be the API root such as https://integrate.api.nvidia.com/v1";

/// The response body is never echoed.
pub(super) fn web_page_error() -> AppError {
    ProviderError::new(ErrorKind::InvalidProviderUrl, WEB_PAGE_MESSAGE).into()
}

/// Where a request goes: the agent to use, the provider (its registry entry picks the auth
/// scheme) and the base URL.
pub struct Route<'a> {
    pub agent: &'a ureq::Agent,
    pub provider: &'a str,
    pub base_url: &'a str,
    /// Checked between retries and while streaming.
    pub cancel: CancelFlag,
}

impl<'a> Route<'a> {
    /// The only way to build a route for a request: the URL must pass `check_route_url` before
    /// any credential can be attached to it.
    pub fn new(
        agent: &'a ureq::Agent,
        provider: &'a str,
        base_url: &'a str,
    ) -> Result<Self, AppError> {
        super::check_route_url(provider, base_url)?;
        Ok(Self::build(agent, provider, base_url))
    }

    fn build(agent: &'a ureq::Agent, provider: &'a str, base_url: &'a str) -> Self {
        Self {
            agent,
            provider,
            base_url,
            cancel: CancelFlag::new(),
        }
    }

    /// Tests point the native adapter at a loopback mock, which the URL policy refuses.
    #[cfg(test)]
    pub fn unchecked(agent: &'a ureq::Agent, provider: &'a str, base_url: &'a str) -> Self {
        Self::build(agent, provider, base_url)
    }

    pub fn with_cancel(mut self, cancel: &CancelFlag) -> Self {
        self.cancel = cancel.clone();
        self
    }
}

/// One request.
pub(super) struct Call<'a> {
    pub provider: &'a str,
    pub method: &'a str,
    pub url: &'a str,
    pub api_key: Option<&'a SecretString>,
    pub body: Option<serde_json::Value>,
    pub cancel: CancelFlag,
}

impl<'a> Call<'a> {
    pub fn new(
        route: &Route<'a>,
        method: &'a str,
        url: &'a str,
        api_key: Option<&'a SecretString>,
        body: Option<serde_json::Value>,
    ) -> Self {
        Self {
            provider: route.provider,
            method,
            url,
            api_key,
            body,
            cancel: route.cancel.clone(),
        }
    }
}

/// True when the server definitely did not start the request: 429, or a DNS/connect failure.
fn rejected_before_processing(err: &ureq::Error) -> bool {
    match err {
        ureq::Error::Status(code, _) => *code == 429,
        ureq::Error::Transport(t) => matches!(
            t.kind(),
            ureq::ErrorKind::Dns | ureq::ErrorKind::ConnectionFailed
        ),
    }
}

pub(super) fn attempt(agent: &ureq::Agent, call: &Call) -> Result<ureq::Response, ProviderError> {
    let mut request = agent.request(call.method, call.url);
    if let Some(key) = call.api_key {
        for (name, value) in auth_headers(call.provider, key.expose()) {
            request = request.set(name, &value);
        }
    }
    let result = match &call.body {
        Some(json) => request.send_json(json),
        None => request.call(),
    };
    let response = result.map_err(|e| {
        let replay_safe = call.method == "GET" || rejected_before_processing(&e);
        let err = classify_error(e, call.provider, &call.cancel);
        if replay_safe {
            err
        } else {
            err.no_retry()
        }
    })?;
    match response.status() {
        200..=299 if looks_like_html(response.header("content-type"), b"") => Err(
            ProviderError::new(ErrorKind::InvalidProviderUrl, WEB_PAGE_MESSAGE),
        ),
        200..=299 => Ok(response),
        code => Err(status_failure(code, None, None, call.provider)),
    }
}

fn jitter() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0.5, |d| f64::from(d.subsec_nanos()) / 1e9)
}

/// Sends with bounded retry. GET retries 429, 5xx, timeouts and network errors; other methods
/// (chat POST) retry only 429 and DNS/connect failures, so a request is never replayed.
pub(super) fn send(agent: &ureq::Agent, call: &Call) -> Result<ureq::Response, AppError> {
    send_with(agent, call, &DEFAULT_POLICY, &mut |d| {
        sleep_unless_cancelled(&call.cancel, d)
    })
}

pub(super) fn send_with(
    agent: &ureq::Agent,
    call: &Call,
    policy: &RetryPolicy,
    sleep: &mut dyn FnMut(Duration),
) -> Result<ureq::Response, AppError> {
    retry(policy, &call.cancel, &mut jitter, sleep, &mut |_| {
        attempt(agent, call)
    })
}
