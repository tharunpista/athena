//! OpenAI-compatible providers: base URLs, model listing and chat streaming.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::time::Duration;

use crate::cancel::CancelFlag;
use crate::config::{ProviderEntry, SecretString};
use crate::display::is_hidden;
use crate::error::AppError;

mod anthropic;
mod errors;
mod pagination;
mod registry;
mod ssrf;
mod transport;

use errors::NO_TOOLS_MESSAGE;
pub use errors::{auth_rejected_message, ErrorKind, ProviderError};
use ssrf::looks_like_html;
pub use ssrf::{
    base_url_looks_like_web_page, is_dashboard_url, local_endpoint_flag, register_local_endpoint,
    unregister_local_endpoint, validate_local_endpoint_url,
};
pub use transport::Agents;
pub use transport::Route;
use transport::{attempt, is_timeout, send, web_page_error, Call, GuardedRead};
#[cfg(test)]
use transport::{auth_headers, build_guarded_agent};

const MAX_MODELS_BODY: usize = 8 * 1024 * 1024;
/// OAuth replies are small JSON objects.
const MAX_OAUTH_BODY: usize = 64 * 1024;
/// Overall wait for one model-list page, device-login form and error-free body read.
const BODY_WAIT: Duration = Duration::from_secs(60);

#[derive(Debug, PartialEq, Eq)]
pub enum SseEvent {
    Skip,
    Done,
    Delta(String),
    /// The raw `delta.tool_calls` array of one chunk.
    ToolCalls(serde_json::Value),
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ToolCall {
    pub id: String,
    pub name: String,
    /// JSON text, concatenated from the streamed pieces.
    pub arguments: String,
}

/// One finished model turn.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ChatTurn {
    pub text: String,
    pub tool_calls: Vec<ToolCall>,
    /// The model the reply names, when the stream says so.
    pub model: Option<String>,
}

const MAX_TOOL_CALLS: usize = 32;

/// Merges one chunk's `delta.tool_calls` into `acc`: pieces are concatenated per `index`.
/// Pure: no I/O.
pub fn accumulate_tool_calls(
    acc: &mut Vec<ToolCall>,
    deltas: &serde_json::Value,
) -> Result<(), AppError> {
    for (position, entry) in deltas.as_array().into_iter().flatten().enumerate() {
        let index = entry["index"].as_u64().map_or(position, |i| i as usize);
        if index >= MAX_TOOL_CALLS {
            return Err(AppError::Runtime(
                "provider sent too many tool calls".into(),
            ));
        }
        if acc.len() <= index {
            acc.resize_with(index + 1, ToolCall::default);
        }
        let call = &mut acc[index];
        if let Some(id) = entry["id"].as_str() {
            call.id.push_str(id);
        }
        if let Some(name) = entry["function"]["name"].as_str() {
            call.name.push_str(name);
        }
        if let Some(args) = entry["function"]["arguments"].as_str() {
            call.arguments.push_str(args);
        }
    }
    Ok(())
}

/// One line of an SSE stream. Pure: no I/O.
pub fn parse_sse_line(line: &str) -> Result<SseEvent, AppError> {
    let Some(data) = line.trim_end_matches('\r').strip_prefix("data:") else {
        return Ok(SseEvent::Skip); // blank, comment (`:`) or another field
    };
    let data = data.trim_start();
    if data == "[DONE]" {
        return Ok(SseEvent::Done);
    }
    let value: serde_json::Value = serde_json::from_str(data)
        .map_err(|_| AppError::Runtime("malformed data in provider stream".into()))?;
    let delta = &value["choices"][0]["delta"];
    if delta["tool_calls"].is_array() {
        return Ok(SseEvent::ToolCalls(delta["tool_calls"].clone()));
    }
    Ok(match delta["content"].as_str() {
        Some(text) if !text.is_empty() => SseEvent::Delta(text.to_owned()),
        _ => SseEvent::Skip,
    })
}

/// The `model` an OpenAI-style stream chunk names. Pure: no I/O.
fn sse_model(line: &str) -> Option<String> {
    let data = line
        .trim_end_matches('\r')
        .strip_prefix("data:")?
        .trim_start();
    let value: serde_json::Value = serde_json::from_str(data).ok()?;
    value["model"].as_str().map(str::to_owned)
}

/// Config overrides win over the built-in defaults. `base_url` is validated at config load.
pub fn resolve_base_url(
    provider: &str,
    overrides: &BTreeMap<String, ProviderEntry>,
) -> Result<String, AppError> {
    if let Some(entry) = overrides.get(provider) {
        return Ok(entry.base_url.clone());
    }
    match registry::find(provider) {
        Some(def) if def.needs_account() => Err(AppError::Config(format!(
            "provider `{provider}` needs an account id: set providers.{provider}.base_url in the config"
        ))),
        Some(def) => Ok(def.base_url.to_owned()),
        None => Err(AppError::Config(format!(
            "unknown provider `{provider}`: add providers.{provider}.base_url to the config"
        ))),
    }
}

/// Offline URL policy: https (plain http to loopback only for local providers), no credentials,
/// no private or metadata addresses, no dashboard pages. The error never echoes the URL.
pub fn check_base_url(provider: &str, url: &str) -> Result<(), AppError> {
    let local = registry::allows_loopback(provider);
    ssrf::validate_provider_url(url, local)
        .map_err(|e| AppError::Config(format!("base_url for `{provider}` is not allowed: {e}")))
}

/// The URL policy every request passes before a credential is attached. The native Anthropic
/// adapter also pins its host: its `x-api-key` is that vendor's key and goes nowhere else.
pub fn check_route_url(provider: &str, url: &str) -> Result<(), AppError> {
    check_base_url(provider, url)?;
    let host = ssrf::split_origin(url).map(|(_, host, _)| host);
    if anthropic::is_anthropic(provider) && host.as_deref() != Some(anthropic::HOST) {
        return Err(AppError::Config(format!(
            "base_url for `{provider}` must be https://{}",
            anthropic::HOST
        )));
    }
    Ok(())
}

/// The built-in URL for `provider`, ignoring any saved override. None for unknown providers
/// and for those whose URL needs an account id.
pub fn builtin_base_url(provider: &str) -> Option<&'static str> {
    registry::find(provider)
        .filter(|def| !def.needs_account())
        .map(|def| def.base_url)
}

/// True for a built-in provider that is not local: its credential is an API key or OAuth session,
/// never a local endpoint.
/// True only for a registered local runtime (ollama, lmstudio). Any other id is unknown, and an
/// unknown id may use a local endpoint only once one is registered for it.
pub fn is_local_runtime(provider: &str) -> bool {
    registry::find(provider).is_some_and(|def| def.is_local())
}

pub fn is_cloud_provider(provider: &str) -> bool {
    registry::find(provider).is_some_and(|def| !def.is_local())
}

/// The registry URL of a local provider (ollama, lmstudio); None for every other id.
pub fn local_default_url(provider: &str) -> Option<&'static str> {
    registry::find(provider)
        .filter(|def| def.is_local())
        .map(|def| def.base_url)
}

/// True for providers whose endpoint holds a user account id (Cloudflare).
pub fn needs_account(provider: &str) -> bool {
    registry::find(provider).is_some_and(|def| def.needs_account())
}

/// The account-scoped endpoint, built from the registry template. The id must be exactly 32 ASCII
/// letters or digits, so no `/`, `.` or `@` can reach the path.
pub fn account_base_url(provider: &str, account: &str) -> Option<String> {
    registry::find(provider)
        .filter(|d| d.needs_account())?
        .base_url_for(Some(account))
}

/// The providers the menus have always listed. Callers number them, so the list stays fixed
/// until the menu tests move to `all_providers`.
const MENU_PROVIDERS: [&str; 10] = [
    "openai",
    "anthropic",
    "gemini",
    "nvidia",
    "openrouter",
    "groq",
    "deepseek",
    "qwen",
    "kimi",
    "ollama",
];

/// Menu built-ins plus configured names, sorted and unique.
pub fn known_providers(overrides: &BTreeMap<String, ProviderEntry>) -> Vec<String> {
    let mut names: Vec<String> = MENU_PROVIDERS
        .iter()
        .map(|id| (*id).to_owned())
        .chain(overrides.keys().cloned())
        .collect();
    names.sort();
    names.dedup();
    names
}

/// Every registry provider plus configured names, sorted and unique.
pub fn all_providers(overrides: &BTreeMap<String, ProviderEntry>) -> Vec<String> {
    let mut names: Vec<String> = registry::REGISTRY
        .iter()
        .map(|def| def.id.to_owned())
        .chain(overrides.keys().cloned())
        .collect();
    names.sort();
    names.dedup();
    names
}

fn endpoint(base_url: &str, path: &str) -> String {
    format!("{}/{path}", base_url.trim_end_matches('/'))
}

/// Sorted, de-duplicated model IDs from `GET {base}/models`.
#[cfg(test)] // production callers share one agent via `list_models_with`
pub fn list_models(
    base_url: &str,
    api_key: Option<&SecretString>,
    timeout_secs: u64,
) -> Result<Vec<String>, AppError> {
    let agent = build_guarded_agent(timeout_secs, true);
    list_models_with(&Route::new(&agent, "ollama", base_url)?, api_key)
}

/// As `list_models`, over a caller-owned agent so connections and timeouts are shared. A paging
/// note (cycle or page limit) goes to stderr as fixed text.
pub fn list_models_with(
    route: &Route,
    api_key: Option<&SecretString>,
) -> Result<Vec<String>, AppError> {
    let (ids, note) = list_models_noted(route, api_key)?;
    if let Some(note) = note {
        let _ = writeln!(std::io::stderr(), "{note}"); // best effort: a closed stderr is not an error
    }
    Ok(ids)
}

/// Sorted, de-duplicated model IDs over at most `MAX_PAGES` pages, plus the fixed note when paging
/// was cut short. A cursor already requested ends paging, so a looping provider cannot hang it.
fn list_models_noted(
    route: &Route,
    api_key: Option<&SecretString>,
) -> Result<(Vec<String>, Option<&'static str>), AppError> {
    let base = endpoint(route.base_url, registry::paths(route.provider).1);
    let (mut ids, mut asked): (Vec<String>, Vec<String>) = (Vec::new(), Vec::new());
    let mut cursor: Option<(&str, String)> = None;
    let mut note = None;
    for page in 1..=pagination::MAX_PAGES {
        let url = match &cursor {
            Some((param, token)) => {
                format!("{base}?{param}={}", pagination::encode_query_value(token))
            }
            None => base.clone(),
        };
        let json = fetch_models_page(route, &url, api_key)?;
        ids.extend(model_ids(json["data"].as_array().into_iter().flatten()));
        cursor = pagination::next_cursor(&json);
        let Some((_, token)) = &cursor else { break };
        if asked.contains(token) {
            note = Some(pagination::CYCLE_NOTE);
            break;
        }
        asked.push(token.clone());
        if page == pagination::MAX_PAGES {
            note = Some(pagination::LIMIT_NOTE);
        }
    }
    ids.sort();
    ids.dedup();
    Ok((ids, note))
}

/// The listed IDs. One with a hidden character is dropped: it is printed wherever models are.
fn model_ids<'a>(data: impl IntoIterator<Item = &'a serde_json::Value>) -> Vec<String> {
    data.into_iter()
        .filter_map(|m| m["id"].as_str().filter(|id| !id.chars().any(is_hidden)))
        .map(str::to_owned)
        .collect()
}

/// One model-list page; a body without a `data` array is malformed. Bodies are never echoed.
fn fetch_models_page(
    route: &Route,
    url: &str,
    api_key: Option<&SecretString>,
) -> Result<serde_json::Value, AppError> {
    let malformed = || AppError::Runtime("provider returned malformed model list".into());
    let response = send(route.agent, &Call::new(route, "GET", url, api_key, None))?;
    let mut raw = Vec::new();
    GuardedRead::new(
        response.into_reader(),
        &route.cancel,
        BODY_WAIT,
        MAX_MODELS_BODY,
    )
    .read_to_end(&mut raw)
    .map_err(|_| {
        if route.cancel.is_cancelled() {
            AppError::Cancelled
        } else {
            malformed()
        }
    })?;
    let json: serde_json::Value = serde_json::from_slice(&raw).map_err(|_| web_page_error())?;
    json["data"]
        .is_array()
        .then_some(json)
        .ok_or_else(malformed)
}

const MAX_PROBE_BODY: usize = 256 * 1024;

/// One bounded `GET {base}/models`: a single attempt with the transport's size cap, deadline and
/// cancel rules, returning the sorted model ids. A body without a `data` array is malformed.
pub fn probe_models(
    route: &Route,
    api_key: Option<&SecretString>,
) -> Result<Vec<String>, ProviderError> {
    let url = endpoint(route.base_url, registry::paths(route.provider).1);
    let response = attempt(route.agent, &Call::new(route, "GET", &url, api_key, None))?;
    let reader = GuardedRead::new(
        response.into_reader(),
        &route.cancel,
        BODY_WAIT,
        MAX_MODELS_BODY,
    );
    let body = read_probe_body(reader)?;
    let data = body["data"]
        .as_array()
        .ok_or_else(|| ProviderError::new(ErrorKind::MalformedResponse, ""))?;
    let mut ids = model_ids(data);
    ids.sort();
    ids.dedup();
    Ok(ids)
}

/// A parsed probe reply and the time to the response headers.
pub struct ProbeReply {
    pub body: serde_json::Value,
    pub ttfb: Duration,
}

/// Reads and parses a whole probe body. A socket that drops mid-body is a network failure, a body
/// that arrives whole but is not JSON is malformed.
fn read_probe_body(mut reader: impl Read) -> Result<serde_json::Value, ProviderError> {
    use std::io::ErrorKind as Io;
    let mut raw = Vec::new();
    reader.read_to_end(&mut raw).map_err(|e| {
        let dropped = matches!(
            e.kind(),
            Io::ConnectionReset | Io::ConnectionAborted | Io::BrokenPipe | Io::UnexpectedEof
        );
        ProviderError::new(
            if is_timeout(&e) {
                ErrorKind::Timeout
            } else if dropped {
                ErrorKind::NetworkFailure
            } else {
                ErrorKind::MalformedResponse
            },
            "",
        )
    })?;
    serde_json::from_slice(&raw).map_err(|_| ProviderError::new(ErrorKind::MalformedResponse, ""))
}

/// One non-streaming chat request of `max_tokens` (1 on the fast pass) through the guarded transport: a single attempt,
/// no retry, and the whole body read bounded by `total`. Failures carry only fixed text.
pub fn probe_chat(
    route: &Route,
    api_key: Option<&SecretString>,
    model: &str,
    (total, max_tokens): (Duration, u32),
) -> Result<ProbeReply, ProviderError> {
    let fail = |kind| ProviderError::new(kind, "");
    let messages = serde_json::json!([{"role": "user", "content": "hi"}]);
    let body = if anthropic::is_anthropic(route.provider) {
        anthropic::request_body(model, &messages, None, max_tokens, false)
            .map_err(|_| fail(ErrorKind::MalformedResponse))?
    } else {
        serde_json::json!({
            "model": model,
            "messages": messages,
            "max_tokens": max_tokens,
            "stream": false,
        })
    };
    let url = endpoint(route.base_url, registry::paths(route.provider).0);
    let call = Call::new(route, "POST", &url, api_key, Some(body));
    let start = std::time::Instant::now();
    let response = attempt(route.agent, &call)?;
    let ttfb = start.elapsed();
    let reader = GuardedRead::new(
        response.into_reader(),
        &route.cancel,
        total.saturating_sub(ttfb),
        MAX_PROBE_BODY,
    );
    let body = read_probe_body(reader)?;
    let body = if anthropic::is_anthropic(route.provider) {
        anthropic::as_chat_completion(&body)
    } else {
        body
    };
    Ok(ProbeReply { body, ttfb })
}

/// Streams `POST {base}/chat/completions`, forwarding each text delta as it arrives and
/// collecting streamed tool calls.
#[cfg(test)] // production callers share one agent via `stream_chat_with`
pub fn stream_chat(
    base_url: &str,
    api_key: Option<&SecretString>,
    model: &str,
    messages: &serde_json::Value,
    tools: Option<&serde_json::Value>,
    timeout_secs: u64,
    on_delta: &mut dyn FnMut(&str) -> Result<(), AppError>,
) -> Result<ChatTurn, AppError> {
    let agent = build_guarded_agent(timeout_secs, true);
    let route = Route::new(&agent, "ollama", base_url)?;
    stream_chat_with(&route, api_key, model, messages, tools, on_delta)
}

/// Bounds on one chat stream; the defaults apply in production, tests inject smaller ones.
#[derive(Debug, Clone)]
pub struct StreamLimits {
    /// Total time for the whole stream, however slowly it trickles.
    pub deadline: Duration,
    pub max_line: usize,
    pub max_total: usize,
}

impl Default for StreamLimits {
    fn default() -> Self {
        Self {
            deadline: Duration::from_secs(300),
            max_line: 1024 * 1024,
            max_total: 64 * 1024 * 1024,
        }
    }
}

fn stream_error(e: &std::io::Error, cancel: &CancelFlag) -> AppError {
    if cancel.is_cancelled() {
        return AppError::Cancelled;
    }
    let why = if is_timeout(e) {
        "timed out"
    } else if e.kind() == std::io::ErrorKind::InvalidData {
        "exceeded the size limit"
    } else {
        "interrupted"
    };
    AppError::Runtime(format!("provider stream {why}"))
}

/// The next line without its terminator, `None` at end of stream. A line longer than `max` is an
/// error, so one endless line cannot exhaust memory.
fn read_bounded_line(
    reader: &mut impl BufRead,
    max: usize,
    cancel: &CancelFlag,
) -> Result<Option<String>, AppError> {
    let mut raw = Vec::new();
    let n = reader
        .take(max as u64 + 1)
        .read_until(b'\n', &mut raw)
        .map_err(|e| stream_error(&e, cancel))?;
    if n == 0 {
        return Ok(None);
    }
    if raw.len() > max {
        return Err(AppError::Runtime(format!(
            "provider stream line exceeds the {max} byte limit"
        )));
    }
    while raw.last().is_some_and(|b| *b == 10 || *b == 13) {
        raw.pop();
    }
    Ok(Some(String::from_utf8_lossy(&raw).into_owned()))
}

/// As `stream_chat`, over a caller-owned agent (its timeouts apply).
pub fn stream_chat_with(
    route: &Route,
    api_key: Option<&SecretString>,
    model: &str,
    messages: &serde_json::Value,
    tools: Option<&serde_json::Value>,
    on_delta: &mut dyn FnMut(&str) -> Result<(), AppError>,
) -> Result<ChatTurn, AppError> {
    let limits = StreamLimits::default();
    stream_chat_limited(route, api_key, model, messages, tools, &limits, on_delta)
}

pub fn stream_chat_limited(
    route: &Route,
    api_key: Option<&SecretString>,
    model: &str,
    messages: &serde_json::Value,
    tools: Option<&serde_json::Value>,
    limits: &StreamLimits,
    on_delta: &mut dyn FnMut(&str) -> Result<(), AppError>,
) -> Result<ChatTurn, AppError> {
    let native = anthropic::is_anthropic(route.provider);
    if tools.is_some() && !registry::supports_tools(route.provider) {
        return Err(ProviderError::new(ErrorKind::UnsupportedCapability, NO_TOOLS_MESSAGE).into());
    }
    let body = if native {
        let max_tokens = anthropic::DEFAULT_MAX_TOKENS;
        anthropic::request_body(model, messages, tools, max_tokens, true)?
    } else {
        let mut body = serde_json::json!({"model": model, "messages": messages, "stream": true});
        if let Some(tools) = tools {
            body["tools"] = tools.clone();
        }
        body
    };
    let url = endpoint(route.base_url, registry::paths(route.provider).0);
    let call = Call::new(route, "POST", &url, api_key, Some(body));
    let response = send(route.agent, &call)?;
    let mut reader = BufReader::new(GuardedRead::new(
        response.into_reader(),
        &route.cancel,
        limits.deadline,
        limits.max_total,
    ));
    let mut turn = ChatTurn::default();
    let mut native_tools = anthropic::ToolStream::default();
    let mut first_line = true;
    while let Some(line) = read_bounded_line(&mut reader, limits.max_line, &route.cancel)? {
        if first_line && !line.trim().is_empty() {
            first_line = false;
            if looks_like_html(None, line.as_bytes()) {
                return Err(web_page_error());
            }
        }
        let event = if native {
            anthropic::parse_sse_line(&line, &mut native_tools)?
        } else {
            parse_sse_line(&line)?
        };
        if !native && turn.model.is_none() {
            turn.model = sse_model(&line);
        }
        match event {
            SseEvent::Skip => {}
            SseEvent::Done => break,
            SseEvent::Delta(text) => {
                on_delta(&text)?;
                turn.text.push_str(&text);
            }
            SseEvent::ToolCalls(deltas) => accumulate_tool_calls(&mut turn.tool_calls, &deltas)?,
        }
    }
    for (i, call) in turn.tool_calls.iter_mut().enumerate() {
        if call.id.is_empty() {
            call.id = format!("call_{i}");
        }
    }
    Ok(turn)
}

/// One form POST to an OAuth token or revocation endpoint (RFC 6749, RFC 7009). The `Route` is the
/// only way in, so the endpoint has already passed the URL policy and the request goes through the
/// guarded agent. Error statuses are returned, not raised: `(status, body)`, where the body is
/// `None` when it is empty or not the expected JSON. Nothing from the reply is ever logged.
pub fn post_oauth_form<T: serde::de::DeserializeOwned>(
    route: &Route,
    form: &[(&str, &str)],
) -> Result<(u16, Option<T>), AppError> {
    if route.cancel.is_cancelled() {
        return Err(AppError::Cancelled);
    }
    let response = match route.agent.post(route.base_url).send_form(form) {
        Ok(response) | Err(ureq::Error::Status(_, response)) => response,
        Err(_) => return Err(AppError::Runtime("oauth endpoint request failed".into())),
    };
    let status = response.status();
    let body = GuardedRead::new(
        response.into_reader(),
        &route.cancel,
        BODY_WAIT,
        MAX_OAUTH_BODY,
    );
    if route.cancel.is_cancelled() {
        return Err(AppError::Cancelled);
    }
    Ok((status, serde_json::from_reader(body).ok()))
}

const DEVICE_GRANT: &str = "urn:ietf:params:oauth:grant-type:device_code";
const DEVICE_MAX_WAIT_SECS: u64 = 120;
const DEVICE_MAX_INTERVAL_SECS: u64 = 30;

fn device_failed(stage: &str) -> AppError {
    AppError::Runtime(format!("device login failed at {stage}"))
}

/// POSTs a form and parses the JSON reply. Error statuses still carry the RFC 8628 error
/// JSON, so their body is parsed too; callers only read known fields from it.
fn post_form(
    agent: &ureq::Agent,
    url: &str,
    form: &[(&str, &str)],
    (stage, cancel): (&str, &CancelFlag),
) -> Result<serde_json::Value, AppError> {
    let response = match agent.post(url).send_form(form) {
        Ok(response) | Err(ureq::Error::Status(_, response)) => response,
        Err(_) => return Err(device_failed(stage)),
    };
    let body = GuardedRead::new(response.into_reader(), cancel, BODY_WAIT, MAX_MODELS_BODY);
    serde_json::from_reader(body).map_err(|_| {
        if cancel.is_cancelled() {
            AppError::Cancelled
        } else {
            device_failed(stage)
        }
    })
}

fn device_field<'a>(json: &'a serde_json::Value, key: &str) -> Result<&'a str, AppError> {
    json[key]
        .as_str()
        .filter(|v| !v.is_empty())
        .ok_or_else(|| AppError::Runtime(format!("device login response is missing {key}")))
}

const MAX_PROMPT_FIELD: usize = 200;

/// Server text shown on the terminal: no control or bidi characters (blocks ANSI/OSC injection), capped.
fn printable(text: &str) -> String {
    text.chars()
        .filter(|c| !is_hidden(*c))
        .take(MAX_PROMPT_FIELD)
        .collect()
}

/// What a granted device login returned. Wiped on drop; `Debug` is redacted.
pub struct DeviceTokens {
    pub access_token: zeroize::Zeroizing<String>,
    pub refresh_token: Option<zeroize::Zeroizing<String>>,
    pub expires_in: Option<u64>,
    pub scope: Option<String>,
}

impl std::fmt::Debug for DeviceTokens {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DeviceTokens([REDACTED])")
    }
}

/// OAuth device-code login (RFC 8628) for an access token only; see `device_grant`.
#[cfg(test)]
pub fn device_login(
    agent: &ureq::Agent,
    provider: &str,
    urls: (&str, &str),
    client_id: Option<&str>,
    cancel: &CancelFlag,
    prompt_out: &mut dyn Write,
    sleep: &mut dyn FnMut(Duration),
) -> Result<SecretString, AppError> {
    let granted = device_grant(
        agent,
        provider,
        urls,
        client_id,
        cancel,
        (prompt_out, sleep),
    )?;
    Ok(SecretString::new(String::clone(&granted.access_token)))
}

/// OAuth device-code login (RFC 8628): shows the verification URL and user code on
/// `prompt_out`, then polls `token_url` until a token set, a denial, cancel or the deadline.
/// `sleep` is injected; elapsed time is the sum of the sleeps requested, not wall clock.
pub fn device_grant(
    agent: &ureq::Agent,
    provider: &str,
    (device_url, token_url): (&str, &str),
    client_id: Option<&str>,
    cancel: &CancelFlag,
    (prompt_out, sleep): (&mut dyn Write, &mut dyn FnMut(Duration)),
) -> Result<DeviceTokens, AppError> {
    // Both endpoints get the same URL policy as a route: a dashboard or private address
    // never receives the device-code request or the polled token request.
    check_route_url(provider, device_url)?;
    check_route_url(provider, token_url)?;
    let client: Vec<(&str, &str)> = client_id.map(|id| ("client_id", id)).into_iter().collect();
    let device = post_form(agent, device_url, &client, ("device endpoint", cancel))?;
    let device_code = device_field(&device, "device_code")?;
    let user_code = device_field(&device, "user_code")?;
    let url = device_field(&device, "verification_uri")
        .or_else(|_| device_field(&device, "verification_url"))
        .map_err(|_| {
            AppError::Runtime("device login response is missing verification_uri".into())
        })?;
    let mut interval = device["interval"].as_u64().unwrap_or(2).clamp(1, 10);
    let deadline = device["expires_in"]
        .as_u64()
        .map_or(DEVICE_MAX_WAIT_SECS, |s| s.min(DEVICE_MAX_WAIT_SECS));
    show_device_prompt(prompt_out, url, user_code)?;
    let mut form = vec![("grant_type", DEVICE_GRANT), ("device_code", device_code)];
    form.extend(client);
    let mut elapsed = 0;
    loop {
        if cancel.is_cancelled() {
            return Err(AppError::Cancelled);
        }
        let reply = post_form(agent, token_url, &form, ("token endpoint", cancel))?;
        if let Some(tokens) = token_step(&reply, &mut interval)? {
            return Ok(tokens);
        }
        if elapsed + interval > deadline {
            return Err(AppError::Runtime("device login timed out".into()));
        }
        sleep(Duration::from_secs(interval));
        elapsed += interval;
    }
}

fn show_device_prompt(out: &mut dyn Write, url: &str, user_code: &str) -> Result<(), AppError> {
    writeln!(out, "open {}", printable(url))
        .and_then(|()| writeln!(out, "enter code: {}", printable(user_code)))
        .and_then(|()| out.flush())
        .map_err(|_| AppError::Runtime("device login could not show the prompt".into()))
}

/// One token-endpoint reply: `Some(tokens)` when granted, `None` to keep polling (`interval` is
/// raised on `slow_down`), an error for anything final.
fn token_step(
    reply: &serde_json::Value,
    interval: &mut u64,
) -> Result<Option<DeviceTokens>, AppError> {
    if let Some(token) = reply["access_token"].as_str().filter(|t| !t.is_empty()) {
        let text = |key: &str| reply[key].as_str().filter(|t| !t.is_empty());
        return Ok(Some(DeviceTokens {
            access_token: zeroize::Zeroizing::new(token.to_owned()),
            refresh_token: text("refresh_token").map(|t| zeroize::Zeroizing::new(t.to_owned())),
            expires_in: reply["expires_in"].as_u64(),
            scope: text("scope").map(str::to_owned),
        }));
    }
    match reply["error"].as_str() {
        Some("authorization_pending") => {}
        // slow_down adds 5s to the interval, capped at 30s; the 1..=10 clamp is for the first value only.
        Some("slow_down") => *interval = (*interval + 5).min(DEVICE_MAX_INTERVAL_SECS),
        Some("access_denied") => return Err(AppError::Runtime("device login was denied".into())),
        Some("expired_token") => {
            return Err(AppError::Runtime(
                "device login code expired; run the login again".into(),
            ))
        }
        _ => return Err(device_failed("token endpoint")),
    }
    Ok(None)
}

#[cfg(test)]
mod tests;
