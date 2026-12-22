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

/// Model text goes to a terminal, where it could hide or recolour a later prompt: control and
/// bidi characters are shown, not obeyed. Works per character, so splitting a delta changes nothing.
fn printable(text: &str) -> String {
    // A `\r` ending a delta is dropped: its `\n` may open the next one.
    let text = text.replace("\r\n", "\n");
    let text = text.strip_suffix('\r').unwrap_or(&text);
    let mut shown = String::with_capacity(text.len());
    for c in text.chars() {
        let bidi = matches!(c, '\u{61c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}');
        if bidi || (c.is_control() && c != '\n' && c != '\t') {
            shown.extend(c.escape_unicode());
        } else {
            shown.push(c);
        }
    }
    shown
}

/// `--json` writes one event per line; text mode writes only model text, made `printable`. Always
/// flushed so output streams.
fn emit(out: &mut dyn Write, json_mode: bool, event: &Value) -> Result<(), AppError> {
    if json_mode {
        writeln!(out, "{event}")?;
    } else if let Some(text) = event["text"].as_str() {
        write!(out, "{}", printable(text))?;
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

/// How a run with something to save ended. `messages` is the transcript of every completed turn;
/// when the turn limit ran out (`exhausted`) or an error stopped the run after a tool step
/// (`failure`), it holds the progress made so far and ends with tool results, not an answer.
#[derive(Debug)]
pub struct Outcome {
    pub messages: Vec<Value>,
    pub exhausted: bool,
    pub failure: Option<AppError>,
}

/// The provider refused the request itself (malformed or too large), so saving what was in it
/// would make every later request fail the same way.
fn rejected_request(error: &AppError) -> bool {
    matches!(error, AppError::Provider(e) if matches!(e.status, Some(400 | 413 | 422)))
}

const FAILED_CALL: &str = "error: this tool call failed and the turn was aborted";
const SKIPPED_CALL: &str = "error: not run, the turn was aborted";

/// Marks every call of the last assistant message that has no result as not run, so the transcript
/// can be continued.
fn answer_open_calls(messages: &mut Vec<Value>) {
    let Some(at) = messages.iter().rposition(|m| m["role"] == "assistant") else {
        return;
    };
    let answered = messages.len() - at - 1;
    let open: Vec<Value> = (messages[at]["tool_calls"].as_array().into_iter().flatten())
        .skip(answered)
        .map(|call| call["id"].clone())
        .collect();
    for id in open {
        messages.push(json!({"role": "tool", "tool_call_id": id, "content": SKIPPED_CALL}));
    }
}

/// What a failed run may save: the steps from `start` on, cut before the first one holding
/// something the scanner blocks. `None` when no tool step would remain.
fn completed_steps(mut messages: Vec<Value>, start: usize) -> Option<Vec<Value>> {
    // A call that only failed is not a completed step.
    let has_step = |list: &[Value]| {
        list.iter()
            .skip(start)
            .any(|m| m["role"] == "tool" && m["content"] != FAILED_CALL)
    };
    if !has_step(&messages) {
        return None;
    }
    answer_open_calls(&mut messages);
    let blocked = (messages.iter().enumerate().skip(start))
        .find(|(_, m)| scanner::check_outbound(m).is_err())
        .map(|(i, _)| i);
    if let Some(bad) = blocked {
        let step = messages[..=bad]
            .iter()
            .rposition(|m| m["role"] == "assistant")?;
        messages.truncate(step);
    }
    has_step(&messages).then_some(messages)
}

/// Continues `prior` (empty for a fresh run) with `prompt` and returns the full transcript.
/// Calls the model at most `max_turns` times. Each tool call is executed by `run_tool`, whose
/// `Err` (a blocked approval) aborts the run. A set `cancel` flag aborts with `Cancelled`
/// before anything else is returned or saved. Any other error after a completed tool step comes
/// back as `Outcome::failure` beside the steps to save; before one, as a plain `Err`.
pub fn run(
    prior: Vec<Value>,
    prompt: &str,
    limits: (u32, bool),
    cancel: &CancelFlag,
    out: &mut dyn Write,
    mut chat: impl FnMut(
        &Value,
        &mut dyn FnMut(&str) -> Result<(), AppError>,
    ) -> Result<ChatTurn, AppError>,
    mut run_tool: impl FnMut(&ToolCall) -> Result<String, AppError>,
) -> Result<Outcome, AppError> {
    let start = prior.len() + 1;
    let mut messages = Value::Array(prior);
    push(&mut messages, json!({"role": "user", "content": prompt}));
    let ended = drive(&mut messages, limits, cancel, out, &mut chat, &mut run_tool);
    let messages = into_messages(messages);
    match ended {
        Ok(exhausted) => Ok(Outcome {
            messages,
            exhausted,
            failure: None,
        }),
        Err(e @ (AppError::Cancelled | AppError::BrokenPipe)) => Err(e),
        Err(e) if cancel.is_cancelled() || rejected_request(&e) => Err(e),
        Err(e) => match completed_steps(messages, start) {
            Some(messages) => Ok(Outcome {
                messages,
                exhausted: false,
                failure: Some(e),
            }),
            None => Err(e),
        },
    }
}

/// The turn loop behind `run`, appending to `messages`; `Ok(true)` when the turns ran out.
fn drive(
    messages: &mut Value,
    (max_turns, json_mode): (u32, bool),
    cancel: &CancelFlag,
    out: &mut dyn Write,
    chat: &mut impl FnMut(
        &Value,
        &mut dyn FnMut(&str) -> Result<(), AppError>,
    ) -> Result<ChatTurn, AppError>,
    run_tool: &mut impl FnMut(&ToolCall) -> Result<String, AppError>,
) -> Result<bool, AppError> {
    for turn_number in 1..=max_turns {
        check(cancel)?;
        scanner::check_outbound(messages)?;
        let turn = chat(messages, &mut |text| {
            check(cancel)?;
            emit(out, json_mode, &json!({"type": "text", "text": text}))
        })?;
        check(cancel)?;
        if turn.tool_calls.is_empty() {
            if !json_mode && !turn.text.is_empty() {
                writeln!(out)?;
            }
            // Saved and resent with every later turn, so it is scanned like any request.
            let answer = assistant_message(&turn);
            scanner::check_outbound(&answer)?;
            emit(out, json_mode, &json!({"type": "done"}))?;
            push(messages, answer);
            return Ok(false);
        }
        if turn_number == max_turns {
            // Executing tools nobody will answer would only add side effects, so this turn's
            // request is dropped and the transcript keeps the completed turns only.
            return Ok(true);
        }
        push(messages, assistant_message(&turn));
        for call in &turn.tool_calls {
            check(cancel)?;
            let event = json!({"type": "tool_call", "name": call.name, "id": call.id});
            emit(out, json_mode, &event)?;
            let result = run_tool(call).inspect_err(|_| {
                let failed =
                    json!({"role": "tool", "tool_call_id": call.id, "content": FAILED_CALL});
                push(messages, failed);
            })?;
            let ok = !result.starts_with("error:");
            // Recorded before it is reported: the tool has run even if the report fails.
            let message = json!({"role": "tool", "tool_call_id": call.id, "content": result});
            push(messages, message);
            let event = json!({"type": "tool_result", "id": call.id, "ok": ok});
            emit(out, json_mode, &event)?;
        }
    }
    Ok(true)
}

#[cfg(test)]
mod tests;
