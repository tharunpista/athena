use std::cell::{Cell, RefCell};
use std::collections::VecDeque;

use super::*;
use crate::cancel::CancelFlag;
use crate::provider::{ChatTurn, ToolCall};
use serde_json::json;

fn tool_turn(text: &str) -> ChatTurn {
    ChatTurn {
        text: text.into(),
        tool_calls: vec![ToolCall {
            id: "c1".into(),
            name: "read_file".into(),
            arguments: "{}".into(),
        }],
        ..ChatTurn::default()
    }
}

fn text_turn(text: &str) -> ChatTurn {
    ChatTurn {
        text: text.into(),
        tool_calls: vec![],
        ..ChatTurn::default()
    }
}

struct Driven {
    /// `Ok(exhausted)` when the run ended without an error.
    result: Result<bool, AppError>,
    stdout: String,
    calls: usize,
    last_messages: serde_json::Value,
}

/// Drives `run` with scripted turns; once the script is empty the model keeps asking for tools.
fn drive(turns: Vec<ChatTurn>, max_turns: u32, json: bool) -> Driven {
    let mut script: VecDeque<ChatTurn> = turns.into();
    let calls = Cell::new(0usize);
    let last = RefCell::new(serde_json::Value::Null);
    let mut out = Vec::new();
    let result = run(
        Vec::new(),
        "go",
        max_turns,
        json,
        &CancelFlag::new(),
        &mut out,
        |messages, on_delta| {
            calls.set(calls.get() + 1);
            *last.borrow_mut() = messages.clone();
            let turn = script.pop_front().unwrap_or_else(|| tool_turn("again"));
            on_delta(&turn.text)?;
            Ok(turn)
        },
        |_| Ok("file contents".into()),
    );
    Driven {
        result: result.map(|outcome| outcome.exhausted),
        stdout: String::from_utf8(out).unwrap(),
        calls: calls.get(),
        last_messages: last.into_inner(),
    }
}

#[test]
fn tool_call_then_answer_finishes_and_feeds_the_result_back() {
    let d = drive(vec![tool_turn(""), text_turn("done")], 5, false);
    d.result.unwrap();
    assert_eq!(d.calls, 2);
    assert_eq!(d.stdout, "done\n");
    let msgs = d.last_messages.as_array().unwrap();
    assert_eq!(msgs[0]["role"], "user");
    assert_eq!(msgs[1]["role"], "assistant");
    assert_eq!(msgs[1]["tool_calls"][0]["id"], "c1");
    assert_eq!(msgs[1]["tool_calls"][0]["type"], "function");
    assert_eq!(msgs[1]["tool_calls"][0]["function"]["name"], "read_file");
    assert_eq!(msgs[2]["role"], "tool");
    assert_eq!(msgs[2]["tool_call_id"], "c1");
    assert_eq!(msgs[2]["content"], "file contents");
}

#[test]
fn a_model_that_always_requests_tools_exhausts_the_turns() {
    let d = drive(vec![], 3, false);
    assert!(d.result.unwrap(), "the run reports exhaustion");
    assert_eq!(d.calls, 3, "never more than max_turns model calls");
}

#[test]
fn exhaustion_keeps_every_completed_turn_and_drops_the_unanswered_request() {
    let mut out = Vec::new();
    let outcome = run(
        Vec::new(),
        "go",
        2,
        false,
        &CancelFlag::new(),
        &mut out,
        |_, _| Ok(tool_turn("")),
        |_| Ok("file contents".into()),
    )
    .unwrap();
    assert!(outcome.exhausted);
    // user prompt, then turn 1's assistant call and its tool result; turn 2 never ran its tools.
    let roles: Vec<&str> = outcome
        .messages
        .iter()
        .map(|m| m["role"].as_str().unwrap())
        .collect();
    assert_eq!(roles, ["user", "assistant", "tool"]);
    assert_eq!(outcome.messages[2]["content"], "file contents");
}

#[test]
fn json_mode_emits_one_valid_event_per_line() {
    let d = drive(vec![tool_turn("hi"), text_turn("bye")], 5, true);
    d.result.unwrap();
    let events: Vec<serde_json::Value> = d
        .stdout
        .lines()
        .map(|l| serde_json::from_str(l).expect(l))
        .collect();
    let kinds: Vec<&str> = events.iter().map(|e| e["type"].as_str().unwrap()).collect();
    assert_eq!(kinds, ["text", "tool_call", "tool_result", "text", "done"]);
    assert_eq!(events[1]["name"], "read_file");
    assert_eq!(events[2]["ok"], true);
}

#[test]
fn approval_blocked_aborts_the_loop() {
    let mut out = Vec::new();
    let result = run(
        Vec::new(),
        "go",
        5,
        false,
        &CancelFlag::new(),
        &mut out,
        |_, _| Ok(tool_turn("")),
        |_| Err(AppError::ApprovalBlocked("write_file".into())),
    );
    assert!(matches!(result, Err(AppError::ApprovalBlocked(_))));
}

#[test]
fn resumed_run_sends_prior_messages_then_the_new_prompt_in_order() {
    let prior = vec![
        json!({"role": "user", "content": "first"}),
        json!({"role": "assistant", "content": "reply", "tool_calls": []}),
    ];
    let seen = RefCell::new(serde_json::Value::Null);
    let mut out = Vec::new();
    let finished = run(
        prior.clone(),
        "second",
        5,
        false,
        &CancelFlag::new(),
        &mut out,
        |messages, on_delta| {
            *seen.borrow_mut() = messages.clone();
            on_delta("ok")?;
            Ok(text_turn("ok"))
        },
        |_| Ok(String::new()),
    )
    .unwrap();
    let sent = seen.into_inner();
    let sent = sent.as_array().unwrap();
    assert_eq!(&sent[..2], &prior[..]);
    assert_eq!(sent[2], json!({"role": "user", "content": "second"}));
    assert_eq!(sent.len(), 3);
    assert_eq!(
        finished.messages.len(),
        4,
        "the final assistant message is returned"
    );
    assert_eq!(finished.messages[3]["role"], "assistant");
}

#[test]
fn pre_cancelled_run_makes_no_model_call() {
    let cancel = CancelFlag::new();
    cancel.cancel();
    let calls = Cell::new(0);
    let mut out = Vec::new();
    let result = run(
        Vec::new(),
        "go",
        5,
        false,
        &cancel,
        &mut out,
        |_, _| {
            calls.set(calls.get() + 1);
            Ok(text_turn("x"))
        },
        |_| Ok(String::new()),
    );
    assert!(matches!(result, Err(AppError::Cancelled)));
    assert_eq!(calls.get(), 0);
    assert!(out.is_empty());
}

#[test]
fn cancel_during_the_first_turn_discards_the_partial_answer() {
    let cancel = CancelFlag::new();
    let mut out = Vec::new();
    let result = run(
        Vec::new(),
        "go",
        5,
        false,
        &cancel,
        &mut out,
        |_, on_delta| {
            on_delta("part")?;
            cancel.cancel();
            on_delta("ial")?;
            Ok(text_turn("partial"))
        },
        |_| Ok(String::new()),
    );
    assert!(matches!(result, Err(AppError::Cancelled)), "{result:?}");
    let text = String::from_utf8(out).unwrap();
    assert!(!text.contains("ial") && !text.contains("done"), "{text}");
}

#[test]
fn cancel_after_the_turn_returns_skips_tools() {
    let cancel = CancelFlag::new();
    let tools_run = Cell::new(0);
    let mut out = Vec::new();
    let result = run(
        Vec::new(),
        "go",
        5,
        false,
        &cancel,
        &mut out,
        |_, _| {
            cancel.cancel();
            Ok(tool_turn(""))
        },
        |_| {
            tools_run.set(tools_run.get() + 1);
            Ok(String::new())
        },
    );
    assert!(matches!(result, Err(AppError::Cancelled)));
    assert_eq!(tools_run.get(), 0);
}

#[test]
fn a_planted_key_blocks_the_request_before_any_chat_call() {
    let calls = Cell::new(0usize);
    let mut out = Vec::new();
    let result = run(
        Vec::new(),
        "use this key sk-test-0001-abcdef please",
        3,
        false,
        &CancelFlag::new(),
        &mut out,
        |_, _| {
            calls.set(calls.get() + 1);
            Ok(text_turn("sent"))
        },
        |_| Ok(String::new()),
    );
    let err = result.unwrap_err();
    assert_eq!(calls.get(), 0, "the chat function must never be called");
    let shown = format!("{err} {err:?}");
    assert!(!shown.contains("test-0001"));
    assert!(shown.contains("fp-"));
    assert!(out.is_empty());
}

#[test]
fn a_key_returned_by_a_tool_blocks_the_next_request() {
    let calls = Cell::new(0usize);
    let mut out = Vec::new();
    let result = run(
        Vec::new(),
        "go",
        5,
        false,
        &CancelFlag::new(),
        &mut out,
        |_, _| {
            calls.set(calls.get() + 1);
            Ok(tool_turn(""))
        },
        |_| Ok("API_KEY=sk-test-0001-abcdef".into()),
    );
    assert!(result.is_err());
    assert_eq!(calls.get(), 1, "only the first, clean request goes out");
}
