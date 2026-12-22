//! Native Anthropic tool calling: request shaping, replies and streamed tool_use blocks.

use serde_json::json;

use super::super::anthropic::{self, AdapterError};
use super::super::registry;
use super::*;

const SECRET_KEY: &str = "sk-test-PLANTED-0001";

fn tools() -> serde_json::Value {
    json!([{"type": "function", "function": {"name": "read_file", "description": "Read a file.",
        "parameters": {"type": "object", "properties": {"path": {"type": "string"}}}}}])
}

fn body(messages: &serde_json::Value) -> Result<serde_json::Value, AdapterError> {
    anthropic::request_body("m", messages, Some(&tools()), 8, false)
}

#[test]
fn tool_definitions_become_name_description_input_schema() {
    let out = body(&json!([{"role": "user", "content": "hi"}])).unwrap();
    assert_eq!(
        out["tools"],
        json!([{"name": "read_file", "description": "Read a file.",
            "input_schema": {"type": "object", "properties": {"path": {"type": "string"}}}}])
    );
    let none = anthropic::request_body("m", &json!([]), None, 8, false).unwrap();
    assert!(none.get("tools").is_none());
}

fn call_turn() -> serde_json::Value {
    json!([
        {"role": "user", "content": "go"},
        {"role": "assistant", "content": "reading", "tool_calls": [
            {"id": "c1", "type": "function", "function": {"name": "read_file", "arguments": "{\"path\":\"a\"}"}},
            {"id": "c2", "type": "function", "function": {"name": "read_file", "arguments": ""}}]},
        {"role": "tool", "tool_call_id": "c1", "content": "AAA"},
        {"role": "tool", "tool_call_id": "c2", "content": "BBB"}
    ])
}

#[test]
fn assistant_tool_calls_and_results_use_tool_use_and_tool_result_blocks() {
    let out = body(&call_turn()).unwrap();
    assert_eq!(
        out["messages"][1],
        json!({"role": "assistant", "content": [
            {"type": "text", "text": "reading"},
            {"type": "tool_use", "id": "c1", "name": "read_file", "input": {"path": "a"}},
            {"type": "tool_use", "id": "c2", "name": "read_file", "input": {}}]})
    );
    assert_eq!(
        out["messages"][2],
        json!({"role": "user", "content": [
            {"type": "tool_result", "tool_use_id": "c1", "content": "AAA"},
            {"type": "tool_result", "tool_use_id": "c2", "content": "BBB"}]})
    );
    assert_eq!(out["messages"].as_array().unwrap().len(), 3);
}

#[test]
fn an_assistant_turn_without_text_has_no_text_block() {
    let messages = json!([{"role": "assistant", "content": null, "tool_calls": [
        {"id": "c1", "function": {"name": "n", "arguments": "{}"}}]}]);
    let out = body(&messages).unwrap();
    assert_eq!(out["messages"][0]["content"][0]["type"], "tool_use");
    assert_eq!(out["messages"][0]["content"].as_array().unwrap().len(), 1);
}

#[test]
fn a_tool_result_for_an_unknown_id_is_a_typed_error() {
    let messages = json!([{"role": "user", "content": "x"},
        {"role": "tool", "tool_call_id": "ghost", "content": "out"}]);
    assert_eq!(body(&messages), Err(AdapterError::UnknownToolUse));
    let no_id = json!([{"role": "tool", "content": "out"}]);
    assert_eq!(body(&no_id), Err(AdapterError::UnknownToolUse));
}

#[test]
fn tool_call_arguments_that_are_not_json_are_a_typed_error() {
    let messages = json!([{"role": "assistant", "content": null, "tool_calls": [
        {"id": "c1", "function": {"name": "n", "arguments": "{oops"}}]}]);
    assert_eq!(body(&messages), Err(AdapterError::Unsupported));
}

#[test]
fn a_non_streaming_reply_yields_text_and_tool_calls() {
    let reply = json!({"stop_reason": "tool_use", "content": [
        {"type": "text", "text": "ok "},
        {"type": "tool_use", "id": "t1", "name": "read_file", "input": {"path": "a"}}]});
    let turn = anthropic::parse_turn(&reply);
    assert_eq!(turn.text, "ok ");
    assert_eq!(turn.tool_calls.len(), 1);
    assert_eq!(
        (
            turn.tool_calls[0].id.as_str(),
            turn.tool_calls[0].name.as_str()
        ),
        ("t1", "read_file")
    );
    let args: serde_json::Value = serde_json::from_str(&turn.tool_calls[0].arguments).unwrap();
    assert_eq!(args, json!({"path": "a"}));
    let shaped = anthropic::as_chat_completion(&reply);
    assert_eq!(shaped["choices"][0]["message"]["tool_calls"][0]["id"], "t1");
}

fn sse(events: &[&str]) -> String {
    events.iter().map(|e| format!("data: {e}\n\n")).collect()
}

fn stream_turn(events: &[&str]) -> Result<ChatTurn, AppError> {
    let (base, handle) = serve_once(http("200 OK", &sse(events)));
    let agent = build_guarded_agent(5, true);
    let key = SecretString::new(SECRET_KEY.into());
    let route = Route::unchecked(&agent, "anthropic", &base);
    let messages = json!([{"role": "user", "content": "go"}]);
    let turn = stream_chat_with(
        &route,
        Some(&key),
        "m",
        &messages,
        Some(&tools()),
        &mut |_| Ok(()),
    );
    handle.join().unwrap();
    turn
}

const START_T1: &str = r#"{"type":"content_block_start","index":1,"content_block":{"type":"tool_use","id":"t1","name":"read_file","input":{}}}"#;
const STOP_T1: &str = r#"{"type":"content_block_stop","index":1}"#;
const DONE: &str = r#"{"type":"message_stop"}"#;
const MESSAGE_START: &str =
    r#"{"type":"message_start","message":{"id":"m1","role":"assistant","content":[]}}"#;
const MESSAGE_DELTA_TOOL_USE: &str =
    r#"{"type":"message_delta","delta":{"stop_reason":"tool_use"}}"#;
const TEXT_DONE: &str =
    r#"{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"done"}}"#;

fn partial(index: u32, json_piece: &str) -> String {
    json!({"type": "content_block_delta", "index": index,
        "delta": {"type": "input_json_delta", "partial_json": json_piece}})
    .to_string()
}

#[test]
fn a_streamed_tool_use_block_accumulates_partial_json_until_its_stop() {
    let (a, b) = (partial(1, "{\"path\":"), partial(1, "\"a.txt\"}"));
    let text =
        r#"{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"hi"}}"#;
    let end = r#"{"type":"message_delta","delta":{"stop_reason":"tool_use"}}"#;
    let turn = stream_turn(&[text, START_T1, &a, &b, STOP_T1, end, DONE]).unwrap();
    assert_eq!(turn.text, "hi");
    assert_eq!(turn.tool_calls.len(), 1);
    let call = &turn.tool_calls[0];
    assert_eq!((call.id.as_str(), call.name.as_str()), ("t1", "read_file"));
    assert_eq!(call.arguments, "{\"path\":\"a.txt\"}");
}

#[test]
fn a_tool_use_block_without_input_deltas_has_empty_object_arguments() {
    let turn = stream_turn(&[START_T1, STOP_T1, DONE]).unwrap();
    assert_eq!(turn.tool_calls[0].arguments, "{}");
}

#[test]
fn malformed_accumulated_tool_input_is_a_fixed_code_error_not_a_panic() {
    let bad = partial(1, "{\"path\": TOPSECRET");
    let err = stream_turn(&[START_T1, &bad, STOP_T1, DONE])
        .unwrap_err()
        .to_string();
    assert_eq!(err, anthropic::TOOL_INPUT_ERROR);
    assert!(!err.contains("TOPSECRET"));
}

#[test]
fn a_tool_delta_for_a_block_that_never_started_is_a_fixed_code_error() {
    let err = stream_turn(&[&partial(7, "{}"), DONE])
        .unwrap_err()
        .to_string();
    assert_eq!(err, anthropic::TOOL_INPUT_ERROR);
}

#[test]
fn a_tool_loop_over_the_wire_sends_tool_use_then_tool_result() {
    let (base, handle) = serve_seq_with_bodies(vec![
        http(
            "200 OK",
            &sse(&[
                MESSAGE_START,
                START_T1,
                &partial(1, "{\"path\":\"a\"}"),
                STOP_T1,
                MESSAGE_DELTA_TOOL_USE,
                DONE,
            ]),
        ),
        http("200 OK", &sse(&[TEXT_DONE, DONE])),
    ]);
    let agent = build_guarded_agent(5, true);
    let key = SecretString::new(SECRET_KEY.into());
    let route = Route::unchecked(&agent, "anthropic", &base);
    let cancel = crate::cancel::CancelFlag::new();
    let mut out = Vec::new();
    let transcript = crate::agent::run(
        Vec::new(),
        "go",
        (3, false),
        &cancel,
        &mut out,
        |messages, on_delta| {
            stream_chat_with(&route, Some(&key), "m", messages, Some(&tools()), on_delta)
        },
        |call| {
            assert_eq!((call.id.as_str(), call.name.as_str()), ("t1", "read_file"));
            Ok("AAA".to_owned())
        },
    )
    .unwrap();
    let sent: Vec<serde_json::Value> = handle
        .join()
        .unwrap()
        .iter()
        .map(|(_, body)| serde_json::from_str(body).unwrap())
        .collect();
    assert_eq!(
        sent[0]["tools"],
        json!([{"name": "read_file", "description": "Read a file.",
            "input_schema": {"type": "object", "properties": {"path": {"type": "string"}}}}])
    );
    assert_eq!(
        sent[1]["messages"][1]["content"],
        json!([{"type": "tool_use", "id": "t1", "name": "read_file", "input": {"path": "a"}}])
    );
    assert_eq!(
        sent[1]["messages"][2],
        json!({"role": "user", "content": [
            {"type": "tool_result", "tool_use_id": "t1", "content": "AAA"}]})
    );
    assert_eq!(transcript.messages.len(), 4);
    assert_eq!(transcript.messages[3]["content"], "done");
}

#[test]
fn tools_for_a_model_without_tool_support_fail_before_any_request() {
    let agent = build_guarded_agent(5, true);
    let route = Route::unchecked(&agent, "sarvam", "http://127.0.0.1:1/v1/");
    let messages = json!([{"role": "user", "content": "x"}]);
    let err = stream_chat_with(
        &route,
        None,
        "m",
        &messages,
        Some(&tools()),
        &mut |_| Ok(()),
    );
    assert_eq!(
        err.unwrap_err().to_string(),
        ProviderError::new(ErrorKind::UnsupportedCapability, errors::NO_TOOLS_MESSAGE).to_string()
    );
}

#[test]
fn tool_support_is_decided_by_the_registry_and_unknown_providers_get_tools() {
    assert!(registry::supports_tools("anthropic"));
    assert!(registry::supports_tools("openai"));
    assert!(registry::supports_tools("my-custom-endpoint"));
    assert!(!registry::supports_tools("sarvam"));
}

#[test]
fn a_user_turn_after_saved_tool_results_merges_into_one_alternating_user_message() {
    let call = json!([{"id": "c1", "type": "function",
        "function": {"name": "read_file", "arguments": "{}"}}]);
    let out = body(&json!([
        {"role": "user", "content": "first"},
        {"role": "assistant", "content": "", "tool_calls": call},
        {"role": "tool", "tool_call_id": "c1", "content": "AAA"},
        {"role": "user", "content": "next prompt"},
        {"role": "user", "content": "and more"}]))
    .unwrap();
    let turns = out["messages"].as_array().unwrap();
    let roles: Vec<_> = turns.iter().map(|t| t["role"].as_str().unwrap()).collect();
    assert_eq!(roles, ["user", "assistant", "user"]);
    assert_eq!(
        turns[2]["content"],
        json!([
            {"type": "tool_result", "tool_use_id": "c1", "content": "AAA"},
            {"type": "text", "text": "next prompt"},
            {"type": "text", "text": "and more"}])
    );
}

#[test]
fn adjacent_plain_user_messages_join_into_one_text() {
    let out = body(&json!([
        {"role": "user", "content": "a"}, {"role": "user", "content": "b"}]))
    .unwrap();
    assert_eq!(
        out["messages"],
        json!([{"role": "user", "content": "a\n\nb"}])
    );
}

#[test]
fn a_transcript_saved_from_a_failed_run_continues_with_the_next_prompt() {
    let calls = ["c1", "c2"]
        .map(|id| crate::provider::ToolCall {
            id: id.into(),
            name: "read_file".into(),
            arguments: "{}".into(),
        })
        .to_vec();
    let mut results = vec![Err(AppError::Runtime("boom".into())), Ok("AAA".to_owned())];
    let outcome = crate::agent::run(
        Vec::new(),
        "go",
        (3, false),
        &crate::cancel::CancelFlag::new(),
        &mut Vec::new(),
        |_, _| {
            Ok(crate::provider::ChatTurn {
                tool_calls: calls.clone(),
                ..Default::default()
            })
        },
        |_| results.pop().unwrap(),
    )
    .unwrap();
    let mut messages = outcome.messages;
    messages.push(json!({"role": "user", "content": "next"}));
    let out = body(&json!(messages)).unwrap();
    let turns = out["messages"].as_array().unwrap();
    let roles: Vec<_> = turns.iter().map(|t| t["role"].as_str().unwrap()).collect();
    assert_eq!(roles, ["user", "assistant", "user"]);
    let blocks = turns[2]["content"].as_array().unwrap();
    assert_eq!(blocks[0]["tool_use_id"], "c1");
    assert_eq!(blocks[1]["tool_use_id"], "c2");
    assert_eq!(blocks[2], json!({"type": "text", "text": "next"}));
}
