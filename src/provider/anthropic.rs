//! Native Anthropic Messages adapter: request shaping, replies and SSE events. Pure: no I/O.
//! Athena's OpenAI-style messages and tool definitions are translated to the native wire format;
//! anything that cannot be translated is a typed error, never dropped.

use std::collections::{BTreeMap, HashSet};
use std::fmt;

use serde_json::{json, Value};

use super::{ChatTurn, SseEvent, ToolCall};
use crate::error::AppError;

/// `max_tokens` is required by Anthropic; probes pass their own (1 on the fast pass).
pub const DEFAULT_MAX_TOKENS: u32 = 1024;

/// The only text shown when a stream carries an `error` event; the event body is never echoed.
pub const STREAM_ERROR: &str = "StreamError: the provider ended the stream with an error event";

/// The one host the native adapter may send its key to.
pub const HOST: &str = "api.anthropic.com";

pub fn is_anthropic(provider: &str) -> bool {
    provider == "anthropic"
}

/// Fixed text for a streamed tool call whose input is not valid JSON; the input is never echoed.
pub const TOOL_INPUT_ERROR: &str =
    "MalformedToolInput: the provider sent tool input that is not valid JSON";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdapterError {
    /// A `tool` message whose `tool_call_id` no earlier assistant tool call carries.
    UnknownToolUse,
    /// A role, content or tool shape the adapter cannot send.
    Unsupported,
}

impl fmt::Display for AdapterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::UnknownToolUse => "UnknownToolUse: a tool result has no matching tool call",
            Self::Unsupported => "message not supported by the Anthropic adapter",
        })
    }
}

impl From<AdapterError> for AppError {
    fn from(err: AdapterError) -> Self {
        AppError::Runtime(err.to_string())
    }
}

fn text_of(message: &Value) -> Result<&str, AdapterError> {
    message["content"].as_str().ok_or(AdapterError::Unsupported)
}

/// An assistant turn: plain text, or `[text?, tool_use...]` blocks. Records the call ids.
fn assistant_turn<'a>(
    message: &'a Value,
    known: &mut HashSet<&'a str>,
) -> Result<Value, AdapterError> {
    let Some(calls) = message["tool_calls"].as_array().filter(|c| !c.is_empty()) else {
        return Ok(json!({"role": "assistant", "content": text_of(message)?}));
    };
    let mut blocks = Vec::new();
    if let Some(text) = message["content"].as_str().filter(|t| !t.is_empty()) {
        blocks.push(json!({"type": "text", "text": text}));
    }
    for call in calls {
        let (id, name) = (call["id"].as_str(), call["function"]["name"].as_str());
        let (Some(id), Some(name)) = (id, name) else {
            return Err(AdapterError::Unsupported);
        };
        let raw = call["function"]["arguments"].as_str().unwrap_or("");
        let input = if raw.is_empty() {
            json!({})
        } else {
            serde_json::from_str(raw).map_err(|_| AdapterError::Unsupported)?
        };
        known.insert(id);
        blocks.push(json!({"type": "tool_use", "id": id, "name": name, "input": input}));
    }
    Ok(json!({"role": "assistant", "content": blocks}))
}

/// Appends a `tool_result` block; consecutive results share one user message.
fn push_tool_result(
    message: &Value,
    known: &HashSet<&str>,
    turns: &mut Vec<Value>,
) -> Result<(), AdapterError> {
    let id = message["tool_call_id"]
        .as_str()
        .filter(|id| known.contains(id))
        .ok_or(AdapterError::UnknownToolUse)?;
    let block = json!({"type": "tool_result", "tool_use_id": id, "content": text_of(message)?});
    let open = turns.last_mut().and_then(|t| {
        let results = t["content"][0]["type"] == "tool_result";
        t["content"].as_array_mut().filter(|_| results)
    });
    match open {
        Some(blocks) => blocks.push(block),
        None => turns.push(json!({"role": "user", "content": [block]})),
    }
    Ok(())
}

/// Appends a user turn; Anthropic needs alternating roles, so a user turn that follows a user
/// turn (a saved `tool_result` turn, then a new prompt) joins it.
fn push_user(text: &str, turns: &mut Vec<Value>) {
    let Some(last) = turns.last_mut().filter(|t| t["role"] == "user") else {
        turns.push(json!({"role": "user", "content": text}));
        return;
    };
    if let Some(blocks) = last["content"].as_array_mut() {
        blocks.push(json!({"type": "text", "text": text}));
    } else {
        let joined = format!("{}\n\n{text}", last["content"].as_str().unwrap_or(""));
        last["content"] = Value::String(joined);
    }
}

/// OpenAI-style tool definitions to `{name, description, input_schema}`.
fn native_tools(tools: &Value) -> Result<Vec<Value>, AdapterError> {
    let list = tools.as_array().ok_or(AdapterError::Unsupported)?;
    list.iter()
        .map(|tool| {
            let function = &tool["function"];
            let name = function["name"].as_str().ok_or(AdapterError::Unsupported)?;
            Ok(json!({
                "name": name,
                "description": function["description"].as_str().unwrap_or(""),
                "input_schema": function["parameters"],
            }))
        })
        .collect()
}

/// OpenAI-style `messages` and `tools` to a Messages body: system text joined into the top-level
/// `system`, tool calls and results as `tool_use` / `tool_result` content blocks.
pub fn request_body(
    model: &str,
    messages: &Value,
    tools: Option<&Value>,
    max_tokens: u32,
    stream: bool,
) -> Result<Value, AdapterError> {
    let (mut system, mut turns, mut known) = (Vec::new(), Vec::new(), HashSet::new());
    for message in messages.as_array().into_iter().flatten() {
        match message["role"].as_str() {
            Some("system") => system.push(text_of(message)?),
            Some("user") => push_user(text_of(message)?, &mut turns),
            Some("assistant") => turns.push(assistant_turn(message, &mut known)?),
            Some("tool") => push_tool_result(message, &known, &mut turns)?,
            _ => return Err(AdapterError::Unsupported),
        }
    }
    let mut body = json!({
        "model": model,
        "max_tokens": max_tokens,
        "messages": turns,
        "stream": stream,
    });
    if !system.is_empty() {
        body["system"] = Value::String(system.join("\n\n"));
    }
    if let Some(tools) = tools {
        body["tools"] = Value::Array(native_tools(tools)?);
    }
    Ok(body)
}

/// A non-streaming reply: text blocks concatenated, `tool_use` blocks as tool calls. Thinking
/// blocks are skipped.
pub fn parse_turn(body: &Value) -> ChatTurn {
    let mut turn = ChatTurn::default();
    for block in body["content"].as_array().into_iter().flatten() {
        match block["type"].as_str() {
            Some("text") => turn.text.push_str(block["text"].as_str().unwrap_or("")),
            Some("tool_use") => turn.tool_calls.push(ToolCall {
                id: block["id"].as_str().unwrap_or("").to_owned(),
                name: block["name"].as_str().unwrap_or("").to_owned(),
                arguments: block["input"].to_string(),
            }),
            _ => {}
        }
    }
    turn
}

/// The reply as an OpenAI-style completion, so the probe validator reads one shape.
pub fn as_chat_completion(body: &Value) -> Value {
    let turn = parse_turn(body);
    let mut message = json!({"role": "assistant", "content": turn.text});
    if !turn.tool_calls.is_empty() {
        message["tool_calls"] = turn
            .tool_calls
            .iter()
            .map(|c| {
                json!({"id": c.id, "type": "function",
                    "function": {"name": c.name, "arguments": c.arguments}})
            })
            .collect();
    }
    json!({"model": body["model"], "choices": [{"message": message}]})
}

/// `tool_use` blocks being streamed, by content-block index.
#[derive(Debug, Default)]
pub struct ToolStream {
    open: BTreeMap<u64, (String, String, String)>,
    finished: usize,
}

impl ToolStream {
    /// Finishes block `index`: its accumulated input must parse as JSON. `None` for text blocks.
    fn finish(&mut self, index: u64) -> Result<Option<Value>, AppError> {
        let Some((id, name, input)) = self.open.remove(&index) else {
            return Ok(None);
        };
        let input = if input.is_empty() {
            "{}".to_owned()
        } else {
            input
        };
        serde_json::from_str::<Value>(&input)
            .map_err(|_| AppError::Runtime(TOOL_INPUT_ERROR.into()))?;
        let position = self.finished;
        self.finished += 1;
        let function = json!({"name": name, "arguments": input});
        Ok(Some(
            json!([{"index": position, "id": id, "function": function}]),
        ))
    }
}

/// One line of an Anthropic SSE stream; the JSON `type` decides, the `event:` line is ignored.
/// A finished `tool_use` block is surfaced as one OpenAI-style tool-call delta.
pub fn parse_sse_line(line: &str, tools: &mut ToolStream) -> Result<SseEvent, AppError> {
    let Some(data) = line.trim_end_matches('\r').strip_prefix("data:") else {
        return Ok(SseEvent::Skip);
    };
    let value: Value = serde_json::from_str(data.trim_start())
        .map_err(|_| AppError::Runtime("malformed data in provider stream".into()))?;
    let index = value["index"].as_u64().unwrap_or(0);
    match (value["type"].as_str(), value["delta"]["type"].as_str()) {
        (Some("message_stop"), _) => Ok(SseEvent::Done),
        (Some("error"), _) => Err(AppError::Runtime(STREAM_ERROR.into())),
        (Some("content_block_start"), _) if value["content_block"]["type"] == "tool_use" => {
            let field = |key: &str| {
                value["content_block"][key]
                    .as_str()
                    .unwrap_or("")
                    .to_owned()
            };
            tools
                .open
                .insert(index, (field("id"), field("name"), String::new()));
            Ok(SseEvent::Skip)
        }
        (Some("content_block_delta"), Some("input_json_delta")) => {
            let piece = value["delta"]["partial_json"].as_str().unwrap_or("");
            let (.., input) = tools
                .open
                .get_mut(&index)
                .ok_or_else(|| AppError::Runtime(TOOL_INPUT_ERROR.into()))?;
            input.push_str(piece);
            Ok(SseEvent::Skip)
        }
        (Some("content_block_stop"), _) => Ok(tools
            .finish(index)?
            .map_or(SseEvent::Skip, SseEvent::ToolCalls)),
        (Some("content_block_delta"), Some("text_delta")) => {
            Ok(match value["delta"]["text"].as_str() {
                Some(text) if !text.is_empty() => SseEvent::Delta(text.to_owned()),
                _ => SseEvent::Skip,
            })
        }
        // message_start, message_delta (its stop_reason is implied by the finished calls), ping,
        // thinking_delta and event types added later.
        _ => Ok(SseEvent::Skip),
    }
}
