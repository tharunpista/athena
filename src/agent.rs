//! The bounded agent loop. Pure over an injected chat-turn function and tool runner, so tests
//! drive it with scripted turns and no HTTP.

use std::io::Write;

use serde_json::{json, Value};

use crate::cancel::CancelFlag;
use crate::error::AppError;
use crate::provider::{ChatTurn, ToolCall};
use crate::scanner;

fn push(messages: &mut Value, message: Value) {
    if let Some(list) = messages.as_array_mut() {
        list.push(message);
    }
}

/// `--json` writes one event per line; text mode writes only model text. Always flushed so
/// output streams.
fn emit(out: &mut dyn Write, json_mode: bool, event: &Value) -> Result<(), AppError> {
    if json_mode {
        writeln!(out, "{event}")?;
    } else if let Some(text) = event["text"].as_str() {
        write!(out, "{text}")?;
    }
    out.flush()?;
    Ok(())
}

fn assistant_message(turn: &ChatTurn) -> Value {
    let calls: Vec<Value> = turn
        .tool_calls
        .iter()
        .map(|c| {
            json!({"id": c.id, "type": "function",
                "function": {"name": c.name, "arguments": c.arguments}})
        })
        .collect();
    let content = (!turn.text.is_empty()).then_some(turn.text.as_str());
    let mut message = json!({"role": "assistant", "content": content});
    if !calls.is_empty() {
        message["tool_calls"] = Value::Array(calls);
    }
    message
}

fn check(cancel: &CancelFlag) -> Result<(), AppError> {
    if cancel.is_cancelled() {
        return Err(AppError::Cancelled);
    }
    Ok(())
}

fn into_messages(messages: Value) -> Vec<Value> {
    match messages {
        Value::Array(list) => list,
        _ => Vec::new(),
    }
}

/// How a run that did not fail ended. `messages` is the transcript of every completed turn; when
/// the turn limit ran out (`exhausted`), it still holds all the progress made so far, and ends
/// with the last tool results rather than an assistant answer.
#[derive(Debug)]
pub struct Outcome {
    pub messages: Vec<Value>,
    pub exhausted: bool,
}

/// Continues `prior` (empty for a fresh run) with `prompt` and returns the full transcript.
/// Calls the model at most `max_turns` times. Each tool call is executed by `run_tool`, whose
/// `Err` (a blocked approval) aborts the run. A set `cancel` flag aborts with `Cancelled`
/// before anything else is returned or saved.
#[allow(clippy::too_many_arguments)]
pub fn run(
    prior: Vec<Value>,
    prompt: &str,
    max_turns: u32,
    json_mode: bool,
    cancel: &CancelFlag,
    out: &mut dyn Write,
    mut chat: impl FnMut(
        &Value,
        &mut dyn FnMut(&str) -> Result<(), AppError>,
    ) -> Result<ChatTurn, AppError>,
    mut run_tool: impl FnMut(&ToolCall) -> Result<String, AppError>,
) -> Result<Outcome, AppError> {
    let mut messages = Value::Array(prior);
    push(&mut messages, json!({"role": "user", "content": prompt}));
    for turn_number in 1..=max_turns {
        check(cancel)?;
        scanner::check_outbound(&messages)?;
        let turn = chat(&messages, &mut |text| {
            check(cancel)?;
            emit(out, json_mode, &json!({"type": "text", "text": text}))
        })?;
        check(cancel)?;
        if turn.tool_calls.is_empty() {
            if !json_mode && !turn.text.is_empty() {
                writeln!(out)?;
            }
            emit(out, json_mode, &json!({"type": "done"}))?;
            push(&mut messages, assistant_message(&turn));
            return Ok(Outcome {
                messages: into_messages(messages),
                exhausted: false,
            });
        }
        if turn_number == max_turns {
            // Executing tools nobody will answer would only add side effects, so this turn's
            // request is dropped and the transcript keeps the completed turns only.
            return Ok(Outcome {
                messages: into_messages(messages),
                exhausted: true,
            });
        }
        push(&mut messages, assistant_message(&turn));
        for call in &turn.tool_calls {
            check(cancel)?;
            let event = json!({"type": "tool_call", "name": call.name, "id": call.id});
            emit(out, json_mode, &event)?;
            let result = run_tool(call)?;
            let ok = !result.starts_with("error:");
            let event = json!({"type": "tool_result", "id": call.id, "ok": ok});
            emit(out, json_mode, &event)?;
            let message = json!({"role": "tool", "tool_call_id": call.id, "content": result});
            push(&mut messages, message);
        }
    }
    Ok(Outcome {
        messages: into_messages(messages),
        exhausted: true,
    })
}

#[cfg(test)]
mod tests;
