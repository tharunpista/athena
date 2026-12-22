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
        (max_turns, json),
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
        (2, false),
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
        (5, false),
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
        (5, false),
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
        (5, false),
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
        (5, false),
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
        (5, false),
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
        (3, false),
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
        (5, false),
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

fn calls_turn(ids: &[&str]) -> ChatTurn {
    ChatTurn {
        tool_calls: ids
            .iter()
            .map(|id| ToolCall {
                id: (*id).into(),
                name: "read_file".into(),
                arguments: "{}".into(),
            })
            .collect(),
        ..ChatTurn::default()
    }
}

/// Runs `go` on top of one earlier exchange with scripted chat and tool results.
fn scripted(
    turns: Vec<Result<ChatTurn, AppError>>,
    results: Vec<Result<&str, AppError>>,
) -> Result<Outcome, AppError> {
    let mut turns: VecDeque<_> = turns.into();
    let mut results: VecDeque<_> = results.into();
    run(
        vec![
            json!({"role": "user", "content": "earlier"}),
            json!({"role": "assistant", "content": "reply"}),
        ],
        "go",
        (9, false),
        &CancelFlag::new(),
        &mut Vec::new(),
        |_, _| turns.pop_front().expect("scripted turn"),
        |_| {
            results
                .pop_front()
                .expect("scripted result")
                .map(Into::into)
        },
    )
}

/// `(role, content or "")` for every message after the two prior ones.
fn added(outcome: &Outcome) -> Vec<(&str, &str)> {
    outcome.messages[2..]
        .iter()
        .map(|m| {
            (
                m["role"].as_str().unwrap(),
                m["content"].as_str().unwrap_or(""),
            )
        })
        .collect()
}

fn boom() -> AppError {
    AppError::Runtime("boom".into())
}

const KEY_RESULT: &str = "API_KEY=sk-test-0001-abcdef";

#[test]
fn a_provider_error_after_a_tool_step_keeps_the_step_and_reports_the_error() {
    let outcome = scripted(vec![Ok(calls_turn(&["c1"])), Err(boom())], vec![Ok("one")]).unwrap();
    assert!(matches!(&outcome.failure, Some(AppError::Runtime(m)) if m == "boom"));
    assert!(!outcome.exhausted);
    assert_eq!(
        added(&outcome),
        [("user", "go"), ("assistant", ""), ("tool", "one")]
    );
}

#[test]
fn a_failed_call_and_the_calls_after_it_are_recorded_as_errors() {
    let blocked = Err(AppError::ApprovalBlocked("write_file".into()));
    let outcome = scripted(
        vec![Ok(calls_turn(&["c1", "c2", "c3"]))],
        vec![Ok("one"), blocked],
    )
    .unwrap();
    assert!(matches!(
        outcome.failure,
        Some(AppError::ApprovalBlocked(_))
    ));
    let results: Vec<_> = outcome.messages[4..]
        .iter()
        .map(|m| (m["tool_call_id"].as_str().unwrap(), m["content"].as_str()))
        .collect();
    assert_eq!(
        results,
        [
            ("c1", Some("one")),
            ("c2", Some(FAILED_CALL)),
            ("c3", Some(SKIPPED_CALL))
        ]
    );
    assert!(FAILED_CALL.starts_with("error:") && SKIPPED_CALL.starts_with("error:"));
}

#[test]
fn an_error_before_any_completed_step_is_returned_bare() {
    let provider = scripted(vec![Err(boom())], vec![]);
    assert!(matches!(provider, Err(AppError::Runtime(_))));
    let tool = scripted(vec![Ok(calls_turn(&["c1", "c2"]))], vec![Err(boom())]);
    assert!(matches!(tool, Err(AppError::Runtime(_))));
}

#[test]
fn a_blocked_request_keeps_only_the_steps_before_the_secret() {
    let outcome = scripted(
        vec![Ok(calls_turn(&["c1"])), Ok(calls_turn(&["c2"]))],
        vec![Ok("one"), Ok(KEY_RESULT)],
    )
    .unwrap();
    assert!(outcome.failure.unwrap().to_string().contains("blocked"));
    assert_eq!(outcome.messages.len(), 5);
    assert_eq!(outcome.messages[4]["content"], "one");
    scanner::check_outbound(&Value::Array(outcome.messages)).unwrap();
}

#[test]
fn a_secret_in_a_step_that_then_fails_is_not_kept_either() {
    let outcome = scripted(
        vec![Ok(calls_turn(&["c1"])), Ok(calls_turn(&["c2", "c3"]))],
        vec![Ok("one"), Ok(KEY_RESULT), Err(boom())],
    )
    .unwrap();
    assert_eq!(outcome.messages.len(), 5);
    scanner::check_outbound(&Value::Array(outcome.messages)).unwrap();
    let only = scripted(
        vec![Ok(calls_turn(&["c1", "c2"]))],
        vec![Ok(KEY_RESULT), Err(boom())],
    );
    assert!(only.is_err());
}

#[test]
fn cancel_and_broken_pipe_after_a_step_still_return_bare_errors() {
    for error in [AppError::Cancelled, AppError::BrokenPipe] {
        let result = scripted(vec![Ok(calls_turn(&["c1"])), Err(error)], vec![Ok("one")]);
        assert!(matches!(
            result,
            Err(AppError::Cancelled | AppError::BrokenPipe)
        ));
    }
    // Ctrl+C can surface as some other error from the interrupted request.
    let cancel = CancelFlag::new();
    let mut turns = VecDeque::from([Ok(calls_turn(&["c1"])), Err(boom())]);
    let result = run(
        Vec::new(),
        "go",
        (9, false),
        &cancel,
        &mut Vec::new(),
        |_, _| {
            let turn = turns.pop_front().unwrap();
            if turn.is_err() {
                cancel.cancel();
            }
            turn
        },
        |_| Ok("one".into()),
    );
    assert!(matches!(result, Err(AppError::Runtime(_))));
}

fn http_error(status: u16) -> AppError {
    crate::provider::ProviderError::new(crate::provider::ErrorKind::ProviderInternal, "HTTP")
        .with_status(status, false)
        .into()
}

#[test]
fn a_rejected_request_after_a_step_saves_nothing() {
    for status in [400, 413, 422] {
        let result = scripted(
            vec![Ok(calls_turn(&["c1"])), Err(http_error(status))],
            vec![Ok("one")],
        );
        assert!(matches!(result, Err(AppError::Provider(_))), "{status}");
    }
    for status in [429, 500] {
        let turns = vec![Ok(calls_turn(&["c1"])), Err(http_error(status))];
        let outcome = scripted(turns, vec![Ok("one")]).unwrap();
        assert!(outcome.failure.is_some(), "{status}");
    }
}

fn answer(text: &str) -> Result<ChatTurn, AppError> {
    Ok(text_turn(text))
}

#[test]
fn a_final_answer_holding_a_secret_is_not_saved() {
    let turns = vec![Ok(calls_turn(&["c1"])), answer(KEY_RESULT)];
    let outcome = scripted(turns, vec![Ok("one")]).unwrap();
    assert!(outcome
        .failure
        .as_ref()
        .unwrap()
        .to_string()
        .contains("blocked"));
    assert_eq!(
        added(&outcome),
        [("user", "go"), ("assistant", ""), ("tool", "one")]
    );
    assert!(scripted(vec![answer(KEY_RESULT)], vec![]).is_err());

    let mut out = Vec::new();
    let result = run(
        Vec::new(),
        "go",
        (3, true),
        &CancelFlag::new(),
        &mut out,
        |_, _| answer(KEY_RESULT),
        |_| Ok(String::new()),
    );
    assert!(result.is_err());
    assert!(!String::from_utf8(out).unwrap().contains("done"));
}

/// Fails once `needle` has been written.
struct FailOn(&'static str, Vec<u8>);

impl Write for FailOn {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.1.extend_from_slice(buf);
        if String::from_utf8_lossy(&self.1).contains(self.0) {
            return Err(std::io::Error::other("disk full"));
        }
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
fn a_call_whose_announcement_failed_is_recorded_as_not_run() {
    let mut ran = 0;
    let outcome = run(
        Vec::new(),
        "go",
        (3, true),
        &CancelFlag::new(),
        &mut FailOn("c2", Vec::new()),
        |_, _| Ok(calls_turn(&["c1", "c2", "c3"])),
        |_| {
            ran += 1;
            Ok("one".into())
        },
    )
    .unwrap();
    assert_eq!(ran, 1);
    assert_eq!(outcome.messages[3]["content"], SKIPPED_CALL);
    assert_eq!(outcome.messages[4]["content"], SKIPPED_CALL);
}

/// Streams `deltas` as one answer; returns what was written and the saved answer.
fn streamed(deltas: &[&str], json_mode: bool) -> (String, String) {
    let mut out = Vec::new();
    let outcome = run(
        Vec::new(),
        "go",
        (1, json_mode),
        &CancelFlag::new(),
        &mut out,
        |_, on_delta| {
            for delta in deltas {
                on_delta(delta)?;
            }
            Ok(text_turn(&deltas.concat()))
        },
        |_| Ok(String::new()),
    )
    .unwrap();
    let saved = outcome.messages[1]["content"].as_str().unwrap().to_owned();
    (String::from_utf8(out).unwrap(), saved)
}

#[test]
fn text_mode_shows_control_and_bidi_characters_instead_of_obeying_them() {
    let deltas = [
        "a\tb\n\u{1b}",
        "[8m\u{7}\u{8}\u{7f}\u{9b}",
        "\u{202e}\u{2066}\u{200f}é",
    ];
    let (shown, saved) = streamed(&deltas, false);
    assert_eq!(
        shown,
        "a\tb\n\\u{1b}[8m\\u{7}\\u{8}\\u{7f}\\u{9b}\\u{202e}\\u{2066}\\u{200f}é\n"
    );
    assert_eq!(saved, deltas.concat());
}

#[test]
fn text_mode_turns_crlf_into_newlines_and_shows_a_lone_carriage_return() {
    let (shown, _) = streamed(&["a\r\nb\r", "\nc\rd"], false);
    assert_eq!(shown, "a\nb\nc\\u{d}d\n");
}

#[test]
fn json_mode_keeps_the_original_text() {
    let (shown, saved) = streamed(&["\u{1b}[8m\r\n\u{202e}"], true);
    let event: Value = serde_json::from_str(shown.lines().next().unwrap()).unwrap();
    assert_eq!(event["text"], saved);
    assert_eq!(saved, "\u{1b}[8m\r\n\u{202e}");
}

#[test]
fn json_mode_escapes_c1_and_bidi_characters_without_changing_the_values() {
    let hostile = "a\u{7f}\u{9b}31m\u{61c}\u{200e}\u{202e}\u{2066}\u{2069}é\u{4e2d}\\u{9b}\n";
    let (shown, saved) = streamed(&[hostile], true);
    let hidden = |line: &str| line.chars().any(crate::display::is_hidden);
    assert!(!shown.lines().any(hidden), "{shown:?}");
    let event: Value = serde_json::from_str(shown.lines().next().unwrap()).unwrap();
    assert_eq!(event["text"], hostile);
    assert_eq!(saved, hostile);
}
