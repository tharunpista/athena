//! The 401/403 wording shared by discovery and probing, and the native Anthropic adapter.

use serde_json::json;

use super::super::anthropic::{self, AdapterError, ToolStream};
use super::super::errors::auth_rejected_message;
use super::*;

const SECRET_KEY: &str = "sk-test-PLANTED-0001";
const BODY_MARKER: &str = "TOPSECRET-BODY";

fn route_err(provider: &str, status: &str) -> (String, String) {
    let (base, handle) = serve_once(http(status, BODY_MARKER));
    let agent = build_guarded_agent(5, true);
    let key = SecretString::new(SECRET_KEY.into());
    let route = Route::unchecked(&agent, provider, &base);
    let msg = list_models_with(&route, Some(&key))
        .unwrap_err()
        .to_string();
    handle.join().unwrap();
    (msg, base)
}

fn assert_safe(msg: &str) {
    assert!(
        !msg.contains(BODY_MARKER) && !msg.contains(SECRET_KEY),
        "{msg}"
    );
}

#[test]
fn discovery_401_and_403_use_the_shared_auth_rejected_wording() {
    for (status, code) in [("401 Unauthorized", 401), ("403 Forbidden", 403)] {
        let (msg, _) = route_err("openai", status);
        assert_eq!(msg, auth_rejected_message(Some(code), "openai"));
        assert!(msg.starts_with("AuthRejected: ") && msg.contains("athena auth login openai"));
        assert_safe(&msg);
    }
}

#[test]
fn probe_401_uses_the_same_wording_as_discovery() {
    let (base, handle) = serve_once(http("401 Unauthorized", BODY_MARKER));
    let agent = build_guarded_agent(5, true);
    let key = SecretString::new(SECRET_KEY.into());
    let route = Route::unchecked(&agent, "openai", &base);
    let err = match probe_chat(&route, Some(&key), "m", (Duration::from_secs(5), 1)) {
        Err(e) => e,
        Ok(_) => panic!("expected a 401"),
    };
    handle.join().unwrap();
    assert_eq!(err.to_string(), auth_rejected_message(Some(401), "openai"));
    assert_safe(&err.to_string());
}

fn msgs() -> serde_json::Value {
    json!([
        {"role": "system", "content": "be brief"},
        {"role": "user", "content": "hi"},
        {"role": "system", "content": "no emojis"},
        {"role": "assistant", "content": "hello"},
        {"role": "user", "content": "bye"}
    ])
}

#[test]
fn the_request_body_hoists_system_text_and_requires_max_tokens() {
    let body = anthropic::request_body("model-x", &msgs(), None, 1024, true).unwrap();
    assert_eq!(body["model"], "model-x");
    assert_eq!(body["max_tokens"], 1024);
    assert_eq!(body["stream"], true);
    assert_eq!(body["system"], "be brief\n\nno emojis");
    assert_eq!(
        body["messages"],
        json!([
            {"role": "user", "content": "hi"},
            {"role": "assistant", "content": "hello"},
            {"role": "user", "content": "bye"}
        ])
    );
    let none = anthropic::request_body(
        "m",
        &json!([{"role": "user", "content": "x"}]),
        None,
        1,
        false,
    );
    assert!(none.unwrap().get("system").is_none());
}

#[test]
fn the_built_system_prompt_becomes_the_top_level_system_field() {
    let prompt = crate::prompt::system_prompt(
        std::path::Path::new("no-such-workspace"),
        &[],
        (crate::cli::WorkMode::Plan, true, true),
        (&mut None, &mut Vec::new()),
    );
    let sent = prompt
        .prepend(&json!([{"role": "user", "content": "hi"}]))
        .unwrap();
    let body = anthropic::request_body("m", &sent, None, 1, false).unwrap();
    assert!(body["system"].as_str().unwrap().contains("Athena"));
    assert_eq!(body["messages"], json!([{"role": "user", "content": "hi"}]));
}

#[test]
fn unsupported_shapes_are_a_typed_error_not_a_silent_drop() {
    let odd = json!([{"role": "user", "content": [{"type": "text"}]}]);
    assert_eq!(
        anthropic::request_body("m", &odd, None, 1, false),
        Err(AdapterError::Unsupported)
    );
    let role = json!([{"role": "function", "content": "x"}]);
    assert_eq!(
        anthropic::request_body("m", &role, None, 1, false),
        Err(AdapterError::Unsupported)
    );
}

#[test]
fn non_streaming_text_blocks_are_concatenated_and_thinking_is_ignored() {
    let body = json!({"model": "model-x", "content": [
        {"type": "thinking", "thinking": "hmm"},
        {"type": "text", "text": "Hello, "},
        {"type": "tool_use", "id": "t", "name": "n", "input": {}},
        {"type": "text", "text": "world"}
    ]});
    assert_eq!(anthropic::parse_turn(&body).text, "Hello, world");
    assert_eq!(anthropic::parse_turn(&json!({"content": []})).text, "");
    assert_eq!(anthropic::parse_turn(&json!({})).text, "");
    let shaped = anthropic::as_chat_completion(&body);
    assert_eq!(shaped["choices"][0]["message"]["content"], "Hello, world");
    assert_eq!(shaped["model"], "model-x");
}

fn event(json_text: &str) -> Result<SseEvent, AppError> {
    anthropic::parse_sse_line(&format!("data: {json_text}"), &mut ToolStream::default())
}

#[test]
fn every_anthropic_sse_event_type_is_handled() {
    let skip = [
        r#"{"type":"message_start","message":{"id":"m","content":[]}}"#,
        r#"{"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}"#,
        r#"{"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":"x"}}"#,
        r#"{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":""}}"#,
        r#"{"type":"content_block_stop","index":0}"#,
        r#"{"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":3}}"#,
        r#"{"type":"ping"}"#,
        r#"{"type":"something_new"}"#,
    ];
    for fixture in skip {
        assert_eq!(event(fixture).unwrap(), SseEvent::Skip, "{fixture}");
    }
    let text =
        r#"{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"Hi"}}"#;
    assert_eq!(event(text).unwrap(), delta("Hi"));
    assert_eq!(event(r#"{"type":"message_stop"}"#).unwrap(), SseEvent::Done);
    for line in ["", "event: ping", ": comment", "event: message_stop"] {
        assert_eq!(
            anthropic::parse_sse_line(line, &mut ToolStream::default()).unwrap(),
            SseEvent::Skip,
            "{line:?}"
        );
    }
    assert!(event("{not json").is_err());
}

#[test]
fn an_sse_error_event_ends_with_a_fixed_code_and_no_body() {
    let fixture = format!(
        r#"{{"type":"error","error":{{"type":"overloaded_error","message":"{BODY_MARKER} {SECRET_KEY}"}}}}"#
    );
    let msg = event(&fixture).unwrap_err().to_string();
    assert_eq!(msg, anthropic::STREAM_ERROR);
    assert_safe(&msg);
}

fn anthropic_stream(body: &str, key: &str) -> (Result<ChatTurn, AppError>, String, String) {
    let (base, handle) = serve_once(http("200 OK", body));
    let agent = build_guarded_agent(5, true);
    let key = SecretString::new(key.into());
    let route = Route::unchecked(&agent, "anthropic", &base);
    let mut seen = String::new();
    let turn = stream_chat_with(&route, Some(&key), "model-x", &msgs(), None, &mut |d| {
        seen.push_str(d);
        Ok(())
    });
    (turn, seen, handle.join().unwrap().to_lowercase())
}

const TEXT_STREAM: &str = "event: message_start\ndata: {\"type\":\"message_start\"}\n\n\
event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0}\n\n\
event: ping\ndata: {\"type\":\"ping\"}\n\n\
event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"Hel\"}}\n\n\
event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"lo\"}}\n\n\
event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n\
event: message_delta\ndata: {\"type\":\"message_delta\"}\n\n\
event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n\
data: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":\"AFTER\"}}\n\n";

#[test]
fn an_anthropic_chat_stream_posts_messages_with_native_headers_and_ends_at_message_stop() {
    let (turn, seen, head) = anthropic_stream(TEXT_STREAM, SECRET_KEY);
    let turn = turn.unwrap();
    assert_eq!((turn.text.as_str(), seen.as_str()), ("Hello", "Hello"));
    assert!(turn.tool_calls.is_empty());
    assert!(head.starts_with("post /v1/messages "), "{head}");
    assert!(head.contains(&format!("x-api-key: {}", SECRET_KEY.to_lowercase())));
    assert!(head.contains("anthropic-version: 2023-06-01"));
    assert!(head.contains("content-type: application/json"));
    assert!(
        !head.contains("authorization") && !head.contains('?'),
        "{head}"
    );
    assert!(!head.contains("bearer"));
}

#[test]
fn an_anthropic_stream_that_ends_with_an_error_event_fails_safely() {
    let body = format!(
        "data: {{\"type\":\"content_block_delta\",\"delta\":{{\"type\":\"text_delta\",\"text\":\"a\"}}}}\n\n\
         data: {{\"type\":\"error\",\"error\":{{\"message\":\"{BODY_MARKER} {SECRET_KEY}\"}}}}\n\n"
    );
    let (turn, seen, _) = anthropic_stream(&body, SECRET_KEY);
    let msg = turn.unwrap_err().to_string();
    assert_eq!(
        (msg.as_str(), seen.as_str()),
        (anthropic::STREAM_ERROR, "a")
    );
    assert_safe(&msg);
}

#[test]
fn an_anthropic_401_is_auth_rejected_with_the_shared_wording_and_no_leak() {
    let (base, handle) = serve_once(http("401 Unauthorized", BODY_MARKER));
    let agent = build_guarded_agent(5, true);
    let key = SecretString::new(SECRET_KEY.into());
    let route = Route::unchecked(&agent, "anthropic", &base);
    let err = stream_chat_with(&route, Some(&key), "m", &msgs(), None, &mut |_| Ok(()));
    let msg = err.unwrap_err().to_string();
    handle.join().unwrap();
    assert_eq!(msg, auth_rejected_message(Some(401), "anthropic"));
    assert_safe(&msg);
}

#[test]
fn anthropic_discovery_sends_x_api_key_and_version_but_no_bearer() {
    let body = r#"{"data":[{"id":"model-b"},{"id":"model-a"}]}"#;
    let (base, handle) = serve_once(http("200 OK", body));
    let agent = build_guarded_agent(5, true);
    let key = SecretString::new(SECRET_KEY.into());
    let route = Route::unchecked(&agent, "anthropic", &base);
    assert_eq!(
        list_models_with(&route, Some(&key)).unwrap(),
        ["model-a", "model-b"]
    );
    let head = handle.join().unwrap().to_lowercase();
    assert!(head.starts_with("get /v1/models "), "{head}");
    assert!(head.contains(&format!("x-api-key: {}", SECRET_KEY.to_lowercase())));
    assert!(head.contains("anthropic-version: 2023-06-01"));
    assert!(
        !head.contains("authorization") && !head.contains('?'),
        "{head}"
    );
}

#[test]
fn an_anthropic_probe_posts_messages_and_returns_an_openai_shaped_reply() {
    let reply = r#"{"model":"model-x","content":[{"type":"text","text":"ok"}]}"#;
    let (base, handle) = serve_once(http("200 OK", reply));
    let agent = build_guarded_agent(5, true);
    let key = SecretString::new(SECRET_KEY.into());
    let route = Route::unchecked(&agent, "anthropic", &base);
    let out = probe_chat(&route, Some(&key), "model-x", (Duration::from_secs(5), 1)).unwrap();
    let head = handle.join().unwrap().to_lowercase();
    assert!(head.starts_with("post /v1/messages "), "{head}");
    assert_eq!(out.body["choices"][0]["message"]["content"], "ok");
}
