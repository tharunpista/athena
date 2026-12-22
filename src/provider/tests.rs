use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use super::errors::RetryPolicy;
use super::transport::Call;
use super::*;
use crate::cancel::CancelFlag;

fn accept_within(listener: &TcpListener, wait: Duration) -> std::io::Result<TcpStream> {
    use std::io::{Error, ErrorKind};
    listener.set_nonblocking(true)?;
    let deadline = Instant::now() + wait;
    loop {
        match listener.accept() {
            Ok((conn, _)) => {
                conn.set_nonblocking(false)?;
                return Ok(conn);
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                if Instant::now() >= deadline {
                    return Err(Error::new(ErrorKind::TimedOut, "accept timed out"));
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) => return Err(e),
        }
    }
}

fn delta(text: &str) -> SseEvent {
    SseEvent::Delta(text.to_owned())
}

#[test]
fn sse_text_delta_is_extracted() {
    let line = r#"data: {"choices":[{"delta":{"content":"hi"}}]}"#;
    assert_eq!(parse_sse_line(line).unwrap(), delta("hi"));
    let no_space = r#"data:{"choices":[{"delta":{"content":"x"}}]}"#;
    assert_eq!(parse_sse_line(no_space).unwrap(), delta("x"));
}

#[test]
fn sse_done_blank_comment_and_contentless_lines_are_handled() {
    assert_eq!(parse_sse_line("data: [DONE]").unwrap(), SseEvent::Done);
    for skip in [
        "",
        "\r",
        ": keep-alive",
        "event: ping",
        r#"data: {"choices":[{"delta":{"role":"assistant"}}]}"#,
        r#"data: {"choices":[{"delta":{"content":""}}]}"#,
        r#"data: {"choices":[]}"#,
        r#"data: {"choices":[{"delta":{"content":null}}]}"#,
    ] {
        assert_eq!(parse_sse_line(skip).unwrap(), SseEvent::Skip, "{skip:?}");
    }
}

#[test]
fn sse_malformed_json_is_a_fixed_runtime_error() {
    let err = parse_sse_line("data: {TOPSECRET").unwrap_err();
    assert!(matches!(err, AppError::Runtime(_)));
    assert!(!err.to_string().contains("TOPSECRET"));
}

#[test]
fn base_urls_resolve_for_builtins_and_overrides() {
    let mut overrides = BTreeMap::new();
    assert_eq!(
        resolve_base_url("ollama", &overrides).unwrap(),
        "http://localhost:11434/v1"
    );
    assert_eq!(
        resolve_base_url("openai", &overrides).unwrap(),
        "https://api.openai.com/v1"
    );
    overrides.insert(
        "openai".to_owned(),
        ProviderEntry {
            base_url: "https://proxy.example/v1".into(),
            device_url: None,
            token_url: None,
        },
    );
    overrides.insert(
        "mock".to_owned(),
        ProviderEntry {
            base_url: "http://127.0.0.1:1/v1".into(),
            device_url: None,
            token_url: None,
        },
    );
    assert_eq!(
        resolve_base_url("openai", &overrides).unwrap(),
        "https://proxy.example/v1"
    );
    assert_eq!(
        resolve_base_url("mock", &overrides).unwrap(),
        "http://127.0.0.1:1/v1"
    );
    assert!(matches!(
        resolve_base_url("nope", &overrides),
        Err(AppError::Config(_))
    ));
    assert_eq!(
        known_providers(&overrides),
        [
            "anthropic",
            "deepseek",
            "gemini",
            "groq",
            "kimi",
            "mock",
            "nvidia",
            "ollama",
            "openai",
            "openrouter",
            "qwen"
        ]
    );
    let all = all_providers(&overrides);
    assert!(all.windows(2).all(|w| w[0] < w[1]), "sorted and unique");
    assert_eq!(all.len(), registry::REGISTRY.len() + 1);
    assert!(all.iter().any(|n| n == "cloudflare" && n != "mock"));
}

#[test]
fn all_ten_builtins_resolve_to_their_exact_urls() {
    let expected = [
        ("openai", "https://api.openai.com/v1"),
        ("anthropic", "https://api.anthropic.com/v1"),
        (
            "gemini",
            "https://generativelanguage.googleapis.com/v1beta/openai",
        ),
        ("nvidia", "https://integrate.api.nvidia.com/v1"),
        ("openrouter", "https://openrouter.ai/api/v1"),
        ("groq", "https://api.groq.com/openai/v1"),
        ("deepseek", "https://api.deepseek.com/v1"),
        (
            "qwen",
            "https://dashscope-intl.aliyuncs.com/compatible-mode/v1",
        ),
        ("kimi", "https://api.moonshot.ai/v1"),
        ("ollama", "http://localhost:11434/v1"),
    ];
    let none = BTreeMap::new();
    for (id, url) in expected {
        assert_eq!(resolve_base_url(id, &none).unwrap(), url, "{id}");
    }
    assert!(matches!(
        resolve_base_url("unknown", &none),
        Err(AppError::Config(_))
    ));
}

/// Serves the scripted responses, one connection each, on 127.0.0.1; the handle yields
/// the request heads.
fn serve_seq(responses: Vec<String>) -> (String, JoinHandle<Vec<String>>) {
    let (base, handle) = serve_seq_with_bodies(responses);
    (
        base,
        std::thread::spawn(move || {
            handle
                .join()
                .unwrap()
                .into_iter()
                .map(|(head, _)| head)
                .collect()
        }),
    )
}

/// As `serve_seq`, but the handle yields each request's `(head, body)`.
fn serve_seq_with_bodies(responses: Vec<String>) -> (String, JoinHandle<Vec<(String, String)>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = std::thread::spawn(move || {
        let mut exchanges = Vec::new();
        for response in responses {
            let mut conn = accept_within(&listener, Duration::from_secs(10))
                .expect("mock server: no connection within 10s");
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") {
                conn.read_exact(&mut byte).unwrap();
                head.push(byte[0]);
            }
            // Drain the request body first: closing with unread bytes resets the
            // socket on Windows and the client sees a spurious Io error.
            let head_text = String::from_utf8_lossy(&head).to_ascii_lowercase();
            let body_len: usize = head_text
                .lines()
                .find_map(|line| line.strip_prefix("content-length:"))
                .and_then(|value| value.trim().parse().ok())
                .unwrap_or(0);
            let mut body = vec![0u8; body_len];
            conn.read_exact(&mut body).unwrap();
            conn.write_all(response.as_bytes()).unwrap();
            exchanges.push((
                String::from_utf8_lossy(&head).into_owned(),
                String::from_utf8_lossy(&body).into_owned(),
            ));
        }
        exchanges
    });
    (format!("http://127.0.0.1:{port}/v1/"), handle)
}

/// Serves one canned HTTP response on 127.0.0.1; the handle yields the request head.
fn serve_once(response: String) -> (String, JoinHandle<String>) {
    let (base, handle) = serve_seq(vec![response]);
    (
        base,
        std::thread::spawn(move || handle.join().unwrap().remove(0)),
    )
}

fn http(status: &str, body: &str) -> String {
    format!(
        "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

#[test]
fn list_models_sorts_dedups_and_sends_bearer() {
    let body = r#"{"data":[{"id":"b"},{"id":"a"},{"id":"a"}]}"#;
    let (base, handle) = serve_once(http("200 OK", body));
    let key = SecretString::new("k-123".into());
    assert_eq!(list_models(&base, Some(&key), 5).unwrap(), ["a", "b"]);
    let head = handle.join().unwrap().to_lowercase();
    assert!(head.starts_with("get /v1/models "), "{head}");
    assert!(head.contains("authorization: bearer k-123"));
}

#[test]
fn http_errors_report_only_the_status_code() {
    let (base, handle) = serve_once(http("401 Unauthorized", "TOPSECRET"));
    let key = SecretString::new("k-123".into());
    let err = list_models(&base, Some(&key), 5).unwrap_err();
    handle.join().unwrap();
    let msg = err.to_string();
    assert!(matches!(&err, AppError::Provider(e) if e.status == Some(401)));
    assert!(msg.contains("401"));
    assert!(!msg.contains("TOPSECRET") && !msg.contains("k-123") && !msg.contains("127.0.0.1"));
}

#[test]
fn malformed_models_json_is_a_fixed_runtime_error() {
    let (base, handle) = serve_once(http("200 OK", "TOPSECRET"));
    let err = list_models(&base, None, 5).unwrap_err();
    handle.join().unwrap();
    assert!(matches!(err, AppError::Provider(_)));
    assert!(!err.to_string().contains("TOPSECRET"));
}

#[test]
fn stream_chat_forwards_deltas_until_done() {
    let body = concat!(
        ": hello\n\n",
        "data: {\"choices\":[{\"delta\":{\"content\":\"Hel\"}}]}\n\n",
        "data: {\"choices\":[{\"delta\":{\"content\":\"lo\"}}]}\n\n",
        "data: [DONE]\n\n",
        "data: {\"choices\":[{\"delta\":{\"content\":\"after\"}}]}\n\n",
    );
    let response = format!("HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n{body}");
    let (base, handle) = serve_once(response);
    let mut got = String::new();
    let messages = serde_json::json!([{"role": "user", "content": "hi"}]);
    let turn = stream_chat(&base, None, "m", &messages, None, 5, &mut |t| {
        got.push_str(t);
        Ok(())
    })
    .unwrap();
    assert_eq!(turn.text, "Hello");
    assert!(turn.tool_calls.is_empty());
    assert!(handle
        .join()
        .unwrap()
        .starts_with("POST /v1/chat/completions "));
    assert_eq!(got, "Hello");
}

#[test]
fn one_agent_serves_two_sequential_requests() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        for _ in 0..2 {
            let mut conn = accept_within(&listener, Duration::from_secs(10))
                .expect("mock server: no connection within 10s");
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") {
                conn.read_exact(&mut byte).unwrap();
                head.push(byte[0]);
            }
            let body = r#"{"data":[{"id":"m"}]}"#;
            conn.write_all(http("200 OK", body).as_bytes()).unwrap();
        }
    });
    let base = format!("http://127.0.0.1:{port}/v1");
    let agent = build_guarded_agent(5, true);
    let route = Route::unchecked(&agent, "ollama", &base);
    assert_eq!(list_models_with(&route, None).unwrap(), ["m"]);
    assert_eq!(list_models_with(&route, None).unwrap(), ["m"]);
    server.join().unwrap();

    let (base, handle) = serve_once(
        "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\ndata: {\"choices\":[{\"delta\":{\"content\":\"ok\"}}]}\n\ndata: [DONE]\n\n"
            .to_owned(),
    );
    let messages = serde_json::json!([]);
    let route = Route::unchecked(&agent, "ollama", &base);
    let turn = stream_chat_with(&route, None, "m", &messages, None, &mut |_| Ok(()));
    handle.join().unwrap();
    assert_eq!(turn.unwrap().text, "ok");
}

#[test]
fn build_agent_constructs_for_small_and_large_timeouts() {
    let _ = build_guarded_agent(1, true);
    let _ = build_guarded_agent(u64::from(u32::MAX), true);
}

#[test]
fn redirects_are_refused() {
    let redirect = "HTTP/1.1 302 Found
Location: http://127.0.0.1:1/x
Content-Length: 0
Connection: close

";
    let (base, handle) = serve_once(redirect.to_owned());
    let err = list_models(&base, None, 5).unwrap_err();
    handle.join().unwrap();
    assert!(err.to_string().contains("302"), "{err}");
}

fn chunk(json: &str) -> serde_json::Value {
    serde_json::from_str(json).unwrap()
}

#[test]
fn tool_call_deltas_accumulate_per_index_across_chunks() {
    let mut acc = Vec::new();
    let chunks = [
        r#"[{"index":0,"id":"a","type":"function","function":{"name":"read_","arguments":""}}]"#,
        r#"[{"index":1,"id":"b","function":{"name":"grep","arguments":"{\"pat"}}]"#,
        r#"[{"index":0,"function":{"name":"file","arguments":"{\"path\":"}}]"#,
        r#"[{"index":1,"function":{"arguments":"tern\":\"x\"}"}},{"index":0,"function":{"arguments":"\"f\"}"}}]"#,
    ];
    for c in chunks {
        accumulate_tool_calls(&mut acc, &chunk(c)).unwrap();
    }
    let call = |id: &str, name: &str, arguments: &str| ToolCall {
        id: id.into(),
        name: name.into(),
        arguments: arguments.into(),
    };
    assert_eq!(
        acc,
        [
            call("a", "read_file", r#"{"path":"f"}"#),
            call("b", "grep", r#"{"pattern":"x"}"#)
        ]
    );
}

#[test]
fn tool_call_index_is_bounded() {
    let mut acc = Vec::new();
    let err = accumulate_tool_calls(&mut acc, &chunk(r#"[{"index":1000000000}]"#)).unwrap_err();
    assert!(matches!(err, AppError::Runtime(_)));
}

#[test]
fn sse_tool_call_chunk_is_surfaced() {
    let line = r#"data: {"choices":[{"delta":{"tool_calls":[{"index":0}]}}]}"#;
    assert_eq!(
        parse_sse_line(line).unwrap(),
        SseEvent::ToolCalls(chunk(r#"[{"index":0}]"#))
    );
}

#[test]
fn stream_chat_sends_tools_and_returns_tool_calls() {
    let body = concat!(
        "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"c1\",\"function\":{\"name\":\"grep\",\"arguments\":\"{}\"}}]}}]}

",
        "data: [DONE]

",
    );
    let (base, handle) = serve_once(format!(
        "HTTP/1.1 200 OK
Connection: close

{body}"
    ));
    let messages = serde_json::json!([{"role": "user", "content": "hi"}]);
    let tools = serde_json::json!([{"type": "function"}]);
    let turn = stream_chat(
        &base,
        None,
        "m",
        &messages,
        Some(&tools),
        5,
        &mut |_| Ok(()),
    )
    .unwrap();
    handle.join().unwrap();
    assert_eq!(turn.tool_calls.len(), 1);
    assert_eq!(turn.tool_calls[0].id, "c1");
    assert_eq!(turn.tool_calls[0].name, "grep");
}

const DEVICE_JSON: &str = r#"{"device_code":"dev-code-999","user_code":"ABCD-1234","verification_uri":"https://example.test/activate","interval":1}"#;
const PENDING: &str = r#"{"error":"authorization_pending"}"#;

struct DeviceRun {
    result: Result<SecretString, AppError>,
    prompt: String,
    sleeps: Vec<Duration>,
    heads: Vec<String>,
}

fn run_device(bodies: &[&str], cancel: &CancelFlag, cancel_on_sleep: bool) -> DeviceRun {
    let (base, handle) = serve_seq(bodies.iter().map(|b| http("200 OK", b)).collect());
    let (mut prompt, mut sleeps) = (Vec::new(), Vec::new());
    let result = device_login(
        &build_guarded_agent(5, true),
        "ollama",
        (&format!("{base}device"), &format!("{base}token")),
        Some("cid"),
        cancel,
        &mut prompt,
        &mut |d| {
            sleeps.push(d);
            if cancel_on_sleep {
                cancel.cancel();
            }
        },
    );
    let heads = handle.join().unwrap();
    let prompt = String::from_utf8(prompt).unwrap();
    DeviceRun {
        result,
        prompt,
        sleeps,
        heads,
    }
}

#[test]
fn device_login_returns_token_after_pending_without_leaking() {
    let ok = r#"{"access_token":"tok-secret-123"}"#;
    let run = run_device(&[DEVICE_JSON, PENDING, ok], &CancelFlag::new(), false);
    assert_eq!(run.result.unwrap().expose(), "tok-secret-123");
    assert!(run.prompt.contains("https://example.test/activate"));
    assert!(run.prompt.contains("ABCD-1234"));
    assert!(!run.prompt.contains("tok-secret-123") && !run.prompt.contains("dev-code-999"));
    assert_eq!(run.sleeps, [Duration::from_secs(1)]);
    assert!(
        run.heads[1].starts_with("POST /v1/token "),
        "{}",
        run.heads[1]
    );
}

#[test]
fn device_login_strips_escape_sequences_from_the_prompt() {
    let evil = r#"{"device_code":"d","user_code":"AB\u001b[2JCD","verification_uri":"https://e.test/\u001b]0;pwn\u0007x","interval":1}"#;
    let ok = r#"{"access_token":"t"}"#;
    let run = run_device(&[evil, ok], &CancelFlag::new(), false);
    assert!(run.result.is_ok());
    assert!(!run.prompt.contains('\u{1b}') && !run.prompt.contains('\u{7}'));
    assert!(run.prompt.contains("AB[2JCD"), "{}", run.prompt);
}

#[test]
fn device_login_denied_is_a_fixed_error() {
    let denied = r#"{"error":"access_denied","x":"leak-me"}"#;
    let err = run_device(&[DEVICE_JSON, denied], &CancelFlag::new(), false)
        .result
        .unwrap_err();
    assert!(matches!(err, AppError::Runtime(_)));
    let msg = err.to_string();
    assert!(!msg.contains("leak-me") && !msg.contains("dev-code-999") && !msg.contains("ABCD"));
}

#[test]
fn device_login_cancelled_before_first_poll_makes_no_token_request() {
    let cancel = CancelFlag::new();
    cancel.cancel();
    let run = run_device(&[DEVICE_JSON], &cancel, false);
    assert!(matches!(run.result, Err(AppError::Cancelled)));
    assert_eq!(run.heads.len(), 1);
}

#[test]
fn device_login_cancel_during_sleep_stops_before_next_poll() {
    let run = run_device(&[DEVICE_JSON, PENDING], &CancelFlag::new(), true);
    assert!(matches!(run.result, Err(AppError::Cancelled)));
    assert_eq!((run.heads.len(), run.sleeps.len()), (2, 1));
}

#[test]
fn device_login_unknown_error_is_not_echoed() {
    let bad = r#"{"error":"server_exploded_secret_xyz"}"#;
    let err = run_device(&[DEVICE_JSON, bad], &CancelFlag::new(), false)
        .result
        .unwrap_err();
    assert!(matches!(err, AppError::Runtime(_)));
    assert!(!err.to_string().contains("server_exploded_secret_xyz"));
}

#[test]
fn device_login_missing_device_code_is_a_fixed_error() {
    let body = r#"{"user_code":"ABCD-1234","verification_uri":"https://e.test/a","x":"leak-me"}"#;
    let err = run_device(&[body], &CancelFlag::new(), false)
        .result
        .unwrap_err();
    assert!(matches!(err, AppError::Runtime(_)));
    assert!(!err.to_string().contains("leak-me") && !err.to_string().contains("ABCD"));
}

#[test]
fn device_login_slow_down_lengthens_the_next_sleep() {
    let slow = r#"{"error":"slow_down"}"#;
    let ok = r#"{"access_token":"tok"}"#;
    let run = run_device(&[DEVICE_JSON, PENDING, slow, ok], &CancelFlag::new(), false);
    assert!(run.result.is_ok());
    assert_eq!(run.sleeps, [Duration::from_secs(1), Duration::from_secs(6)]);
}

#[test]
fn device_login_times_out_on_the_requested_sleep_sum() {
    let body = r#"{"device_code":"d","user_code":"u","verification_uri":"https://e.test","interval":1,"expires_in":2}"#;
    let run = run_device(
        &[body, PENDING, PENDING, PENDING],
        &CancelFlag::new(),
        false,
    );
    assert_eq!(
        run.result.unwrap_err().to_string(),
        "device login timed out"
    );
    assert_eq!(run.sleeps.len(), 2);
}

#[test]
fn auth_headers_come_from_the_registry_scheme() {
    let anthropic = vec![
        ("x-api-key", "k".to_owned()),
        ("anthropic-version", "2023-06-01".to_owned()),
    ];
    assert_eq!(auth_headers("anthropic", "k"), anthropic);
    let bearer = vec![("Authorization", "Bearer k".to_owned())];
    for id in ["openai", "ollama", "cloudflare", "custom-unknown"] {
        assert_eq!(auth_headers(id, "k"), bearer, "{id}");
    }
}

#[test]
fn the_anthropic_provider_sends_x_api_key_over_the_wire_and_others_send_bearer() {
    let key = SecretString::new("k-123".into());
    let agent = build_guarded_agent(5, true);
    for (id, wanted, absent) in [
        ("anthropic", "x-api-key: k-123", "authorization:"),
        ("openai", "authorization: bearer k-123", "x-api-key"),
    ] {
        let (base, handle) = serve_once(http("200 OK", r#"{"data":[]}"#));
        list_models_with(&Route::unchecked(&agent, id, &base), Some(&key)).unwrap();
        let head = handle.join().unwrap().to_lowercase();
        assert!(
            head.contains(wanted) && !head.contains(absent),
            "{id}: {head}"
        );
    }
}

#[test]
fn only_local_providers_get_the_loopback_agent() {
    let agents = Agents::new(5);
    let (base, handle) = serve_once(http("200 OK", r#"{"data":[{"id":"m"}]}"#));
    assert_eq!(
        list_models_with(&agents.route("ollama", &base).unwrap(), None).unwrap(),
        ["m"]
    );
    handle.join().unwrap();
    let Err(err) = agents.route("openai", &base) else {
        panic!("openai was given a loopback route");
    };
    assert!(err.to_string().contains("not allowed"), "{err}");
}

#[test]
fn a_custom_provider_reaches_a_loopback_mock_but_a_builtin_remote_one_does_not() {
    let agents = Agents::new(5);
    let (base, handle) = serve_once(http("200 OK", r#"{"data":[{"id":"m"}]}"#));
    assert_eq!(
        list_models_with(&agents.route("my-local-llm", &base).unwrap(), None).unwrap(),
        ["m"]
    );
    handle.join().unwrap();
    assert!(check_base_url("my-local-llm", &base).is_ok());
    assert!(check_base_url("openai", &base).is_err());
    for url in [
        "http://10.0.0.5/v1",
        "http://169.254.169.254/v1",
        "http://example.com/v1",
    ] {
        assert!(check_base_url("my-local-llm", url).is_err(), "{url}");
    }
}

const FAST_RETRY: RetryPolicy = RetryPolicy {
    max_attempts: 3,
    base: Duration::ZERO,
    cap: Duration::ZERO,
    max_retry_after: Duration::ZERO,
};

fn call_with_retry(base: &str) -> (Result<ureq::Response, AppError>, usize) {
    call_method_with_retry(base, "GET")
}

fn call_method_with_retry(base: &str, method: &str) -> (Result<ureq::Response, AppError>, usize) {
    let agent = build_guarded_agent(5, true);
    let route = Route::unchecked(&agent, "ollama", base);
    let url = format!("{base}models");
    let body = (method == "POST").then(|| serde_json::json!({}));
    let call = Call::new(&route, method, &url, None, body);
    let mut sleeps = 0;
    let result = transport::send_with(&agent, &call, &FAST_RETRY, &mut |_| sleeps += 1);
    (result, sleeps)
}

#[test]
fn a_retryable_status_is_retried_until_it_succeeds() {
    let (base, handle) = serve_seq(vec![
        http("503 Service Unavailable", ""),
        http("429 Too Many Requests", ""),
        http("200 OK", "{}"),
    ]);
    let (result, sleeps) = call_with_retry(&base);
    assert!(result.is_ok());
    assert_eq!(sleeps, 2);
    assert_eq!(handle.join().unwrap().len(), 3);
}

#[test]
fn chat_post_is_not_retried_on_5xx() {
    let (base, handle) = serve_seq(vec![http("503 Service Unavailable", "")]);
    let (result, sleeps) = call_method_with_retry(&base, "POST");
    assert!(result.unwrap_err().to_string().contains("503"));
    assert_eq!(sleeps, 0);
    assert_eq!(handle.join().unwrap().len(), 1);
}

#[test]
fn chat_post_is_retried_on_429() {
    let (base, handle) = serve_seq(vec![
        http("429 Too Many Requests", ""),
        http("200 OK", "{}"),
    ]);
    let (result, sleeps) = call_method_with_retry(&base, "POST");
    assert!(result.is_ok());
    assert_eq!(sleeps, 1);
    assert_eq!(handle.join().unwrap().len(), 2);
}

/// A refused connection is not retried (an interactive command should fail in milliseconds, not
/// after ~11s of backoff); only 429, 5xx and timeouts are.
#[test]
fn refused_connections_fail_fast_without_retry() {
    for method in ["GET", "POST"] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}/", listener.local_addr().unwrap());
        drop(listener);
        let (result, sleeps) = call_method_with_retry(&base, method);
        assert!(result.is_err(), "{method}");
        assert_eq!(sleeps, 0, "{method}");
    }
}

#[test]
fn a_non_retryable_status_is_sent_once() {
    let (base, handle) = serve_seq(vec![http("401 Unauthorized", "")]);
    let (result, sleeps) = call_with_retry(&base);
    let msg = result.unwrap_err().to_string();
    assert!(msg == auth_rejected_message(Some(401), "ollama"), "{msg}");
    assert_eq!(sleeps, 0);
    assert_eq!(handle.join().unwrap().len(), 1);
}

#[test]
fn retries_stop_at_the_attempt_cap() {
    let (base, handle) = serve_seq(vec![http("500 Err", ""); 3]);
    let (result, sleeps) = call_with_retry(&base);
    assert!(result.unwrap_err().to_string().contains("500"));
    assert_eq!(sleeps, 2);
    assert_eq!(handle.join().unwrap().len(), 3);
}

fn list_err_for(status: &str) -> String {
    let (base, handle) = serve_once(http(status, "TOPSECRET"));
    let key = SecretString::new("k-123".into());
    let msg = list_models(&base, Some(&key), 5).unwrap_err().to_string();
    handle.join().unwrap();
    assert!(!msg.contains("TOPSECRET") && !msg.contains("k-123") && !msg.contains("127.0.0.1"));
    msg
}

#[test]
fn http_status_errors_name_a_fixed_category_and_the_code() {
    for (status, code, hint) in [
        ("401 Unauthorized", "401", "AuthRejected"),
        ("403 Forbidden", "403", "AuthRejected"),
        ("404 Not Found", "404", "base_url"),
        ("302 Found", "302", "redirect"),
    ] {
        let msg = list_err_for(status);
        assert!(msg.contains(code) && msg.contains(hint), "{status}: {msg}");
    }
    let other = list_err_for("500 Internal Server Error");
    assert!(
        other.contains("500") && !other.contains("credential"),
        "{other}"
    );
}

fn dead_base(scheme: &str) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    format!("{scheme}://127.0.0.1:{port}/v1")
}

#[test]
fn connection_refused_is_reported_as_a_connection_failure() {
    let msg = list_models(&dead_base("http"), None, 5)
        .unwrap_err()
        .to_string();
    assert!(msg.contains("could not connect"), "{msg}");
}

#[test]
fn a_silent_server_is_reported_as_a_timeout() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!(
        "http://127.0.0.1:{}/v1",
        listener.local_addr().unwrap().port()
    );
    let handle = std::thread::spawn(move || {
        let conn = accept_within(&listener, Duration::from_secs(10)).unwrap();
        std::thread::sleep(Duration::from_millis(2500));
        drop(conn);
    });
    let msg = list_models(&base, None, 1).unwrap_err().to_string();
    handle.join().unwrap();
    assert!(msg.contains("timed out"), "{msg}");
}

#[test]
fn a_non_tls_server_on_an_https_url_is_reported_as_a_tls_failure() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!(
        "https://127.0.0.1:{}/v1",
        listener.local_addr().unwrap().port()
    );
    let handle = std::thread::spawn(move || {
        let mut conn = accept_within(&listener, Duration::from_secs(10)).unwrap();
        let mut hello = [0u8; 1024];
        let _ = conn.read(&mut hello);
        let _ = conn.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n");
    });
    let msg = list_models(&base, None, 5).unwrap_err().to_string();
    handle.join().unwrap();
    assert!(msg.contains("TLS"), "{msg}");
}

#[test]
fn html_content_type_is_an_invalid_url_error_and_the_body_is_not_echoed() {
    let body = "<html>TOPSECRET</html>";
    let response = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let (base, handle) = serve_once(response);
    let err = list_models(&base, None, 5).unwrap_err().to_string();
    handle.join().unwrap();
    assert!(
        err.contains("web page") && !err.contains("TOPSECRET"),
        "{err}"
    );
}

#[test]
fn html_body_in_a_chat_stream_is_an_invalid_url_error() {
    let (base, handle) = serve_once(
        "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n<!DOCTYPE html><html>TOPSECRET".to_owned(),
    );
    let messages = serde_json::json!([]);
    let err = stream_chat_with(
        &Route::unchecked(&build_guarded_agent(5, true), "ollama", &base),
        None,
        "m",
        &messages,
        None,
        &mut |_| Ok(()),
    )
    .unwrap_err()
    .to_string();
    handle.join().unwrap();
    assert!(
        err.contains("web page") && !err.contains("TOPSECRET"),
        "{err}"
    );
}

#[test]
fn guarded_agent_connects_to_loopback_only_when_allowed() {
    let body = r#"{"data":[{"id":"m"}]}"#;
    let (base, handle) = serve_once(http("200 OK", body));
    let allowed = build_guarded_agent(5, true);
    assert_eq!(
        list_models_with(&Route::unchecked(&allowed, "ollama", &base), None).unwrap(),
        ["m"]
    );
    handle.join().unwrap();

    // A live listener, so only the guard can explain that nothing arrives.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!(
        "http://127.0.0.1:{}/v1",
        listener.local_addr().unwrap().port()
    );
    let refused = build_guarded_agent(5, false);
    let err = list_models_with(&Route::unchecked(&refused, "ollama", &base), None)
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("invalid provider URL") && err.contains("not allowed"),
        "{err}"
    );
    let seen = accept_within(&listener, Duration::from_millis(300)).unwrap_err();
    assert_eq!(seen.kind(), std::io::ErrorKind::TimedOut);
}

#[test]
fn agent_never_disables_tls_verification() {
    // ureq verifies certificates by default; only a custom tls config could turn that off.
    let source = include_str!("../provider.rs");
    for forbidden in ["tls_config", "danger", "NoVerif", "accept_invalid"] {
        assert!(!source.contains(forbidden), "{forbidden}");
    }
}

#[test]
fn registry_keeps_the_existing_builtin_urls() {
    assert_eq!(
        builtin_base_url("openai"),
        Some("https://api.openai.com/v1")
    );
    assert_eq!(
        builtin_base_url("ollama"),
        Some("http://localhost:11434/v1")
    );
    assert_eq!(builtin_base_url("cloudflare"), None);
    assert!(matches!(
        resolve_base_url("cloudflare", &BTreeMap::new()),
        Err(AppError::Config(_))
    ));
    assert!(resolve_base_url("zhipu", &BTreeMap::new()).is_ok());
}

mod anthropic;
mod anthropic_tools;
mod guard;
mod more;
mod pagination;

#[test]
fn a_stream_chunk_naming_a_model_is_remembered_on_the_turn() {
    assert_eq!(
        sse_model(r#"data: {"model":"m-1","choices":[]}"#).as_deref(),
        Some("m-1")
    );
    assert_eq!(sse_model("data: [DONE]"), None);
    assert_eq!(sse_model(": comment"), None);
}

/// A body reader that yields `head`, then fails with `kind`.
struct Failing {
    head: &'static [u8],
    kind: std::io::ErrorKind,
}

impl Read for Failing {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.head.is_empty() {
            return Err(std::io::Error::new(self.kind, "socket"));
        }
        let n = self.head.len().min(buf.len());
        buf[..n].copy_from_slice(&self.head[..n]);
        self.head = &self.head[n..];
        Ok(n)
    }
}

fn probe_read(reader: impl Read) -> Result<serde_json::Value, ProviderError> {
    let reader = GuardedRead::new(reader, &CancelFlag::new(), Duration::from_secs(5), 1024);
    read_probe_body(reader)
}

#[test]
fn a_reset_mid_probe_body_is_a_network_failure() {
    use std::io::ErrorKind::{BrokenPipe, ConnectionAborted, ConnectionReset, UnexpectedEof};
    for kind in [
        ConnectionReset,
        ConnectionAborted,
        BrokenPipe,
        UnexpectedEof,
    ] {
        let err = probe_read(Failing {
            head: b"{\"choi",
            kind,
        })
        .unwrap_err();
        assert_eq!(err.kind, ErrorKind::NetworkFailure, "{kind:?}");
    }
}

#[test]
fn a_complete_but_unparseable_probe_body_is_malformed() {
    let err = probe_read(&b"not json"[..]).unwrap_err();
    assert_eq!(err.kind, ErrorKind::MalformedResponse);
}

#[test]
fn a_probe_body_timeout_stays_a_timeout() {
    let err = probe_read(Failing {
        head: b"",
        kind: std::io::ErrorKind::TimedOut,
    })
    .unwrap_err();
    assert_eq!(err.kind, ErrorKind::Timeout);
}

#[test]
fn a_model_id_with_control_or_bidi_characters_is_never_listed() {
    let body = r#"{"data":[{"id":"ok/é-1"},{"id":"a\u001b[2J"},{"id":"b\u009b31m"},{"id":"c\n"},{"id":"d\u202e"},{"id":"e\u2066"}]}"#;
    let (base, handle) = serve_once(http("200 OK", body));
    assert_eq!(list_models(&base, None, 5).unwrap(), ["ok/é-1"]);
    handle.join().unwrap();

    let (base, handle) = serve_once(http("200 OK", body));
    let agent = build_guarded_agent(5, true);
    let route = Route::new(&agent, "ollama", &base).unwrap();
    assert_eq!(probe_models(&route, None).unwrap(), ["ok/é-1"]);
    handle.join().unwrap();
}

#[test]
fn device_login_text_drops_control_and_bidi_characters() {
    assert_eq!(
        printable("AB\u{1b}[2J\u{202e}CD\u{2066}\u{9b}-12"),
        "AB[2JCD-12"
    );
}
