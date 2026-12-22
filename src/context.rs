//! Keeps each request inside the model's context. Only the outbound copy is cut: the transcript
//! and the saved session stay complete.

use serde_json::Value;

/// Bytes of message text one request may carry.
// shortcut: assumes a 128k-token window at a conservative 3 bytes per token (240 KiB is about 82k
// tokens, leaving 46k for the reply and tool schemas). A smaller window (many local models) or very
// dense text can still overflow; use `Capabilities::context_window` once something fills it.
pub const BUDGET: usize = 240 * 1024;

/// What is kept of the newest result even when the rest of the request already fills the budget.
const MIN_KEPT: usize = 8 * 1024;

/// Room set aside for the line that says how much was cut.
const MARKER_ROOM: usize = 160;

pub const NOTICE: &str = "athena: old tool output is now shortened in requests to save space; \
    the saved session keeps it all";

const STUB: &str = "[output removed to save space; never run a command again to see it]";

/// Bytes of every string in `value`; the JSON around them is covered by the budget's margin.
fn size(value: &Value) -> usize {
    match value {
        Value::String(s) => s.len(),
        Value::Array(list) => list.iter().map(size).sum(),
        Value::Object(map) => map.values().map(size).sum(),
        _ => 0,
    }
}

/// `messages` cut down towards `budget`, and whether anything was cut. Old tool results become a
/// stub, oldest first and only as many as needed. Those of the newest step, which the model has not
/// seen yet, are never stubbed: they share the room left, each keeping its beginning and end. Nothing
/// else changes, so a request that is still too large is sent as it is.
pub fn fit(mut messages: Value, budget: usize) -> (Value, bool) {
    let mut total = size(&messages);
    let mut cut = false;
    if total <= budget {
        return (messages, cut);
    }
    let list = messages.as_array().map_or(&[][..], Vec::as_slice);
    let newest_step = list.iter().rposition(|m| m["tool_calls"].is_array());
    let (old, mut newest): (Vec<_>, Vec<_>) = messages
        .as_array_mut()
        .into_iter()
        .flatten()
        .enumerate()
        .filter(|(_, m)| m["role"] == "tool" && m["content"].is_string())
        .map(|(at, m)| (at, &mut m["content"]))
        .partition(|(at, _)| Some(*at) < newest_step);
    for (_, content) in old {
        if total <= budget {
            break;
        }
        let len = size(content);
        if len > STUB.len() {
            *content = STUB.into();
            total -= len - STUB.len();
            cut = true;
        }
    }
    if total <= budget {
        return (messages, cut);
    }
    // Smallest first, so what a short result does not use goes to the longer ones.
    newest.sort_by_key(|(_, content)| size(content));
    let new: usize = newest.iter().map(|(_, content)| size(content)).sum();
    let mut room = budget.saturating_sub(total - new);
    let mut left = newest.len();
    for (_, content) in newest {
        let share = (room / left).max(MIN_KEPT);
        if size(content) > share {
            *content = shorten(content.as_str().unwrap_or_default(), share).into();
            cut = true;
        }
        room = room.saturating_sub(size(content));
        left -= 1;
    }
    (messages, cut)
}

/// The beginning and end of `text`, at most `room` bytes with the line between them.
fn shorten(text: &str, room: usize) -> String {
    let half = room.saturating_sub(MARKER_ROOM) / 2;
    let (mut head, mut tail) = (half, text.len() - half);
    while !text.is_char_boundary(head) {
        head -= 1;
    }
    while !text.is_char_boundary(tail) {
        tail += 1;
    }
    format!(
        "{}\n[... {} bytes cut to save space; use grep or shell to see that part ...]\n{}",
        &text[..head],
        tail - head,
        &text[tail..]
    )
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn text(bytes: usize) -> String {
        "word ".repeat(bytes / 5)
    }

    /// system, user, then per result an assistant call and its `tool` message.
    fn transcript(results: &[String]) -> Value {
        let mut list = vec![
            json!({"role": "system", "content": "rules"}),
            json!({"role": "user", "content": "go"}),
        ];
        for (i, result) in results.iter().enumerate() {
            let id = format!("call_{i}");
            list.push(
                json!({"role": "assistant", "content": "reading", "tool_calls": [
                {"id": id, "type": "function",
                 "function": {"name": "read_file", "arguments": text(500)}}]}),
            );
            list.push(json!({"role": "tool", "tool_call_id": id, "content": result}));
        }
        Value::Array(list)
    }

    fn results(sent: &Value) -> Vec<&str> {
        let list = sent.as_array().unwrap().iter();
        list.filter(|m| m["role"] == "tool")
            .map(|m| m["content"].as_str().unwrap())
            .collect()
    }

    /// Everything but the content of tool results is what it was.
    fn assert_only_results_changed(before: &Value, after: &Value) {
        let strip = |v: &Value| {
            let mut v = v.clone();
            for m in v.as_array_mut().unwrap() {
                if m["role"] == "tool" {
                    m["content"] = Value::Null;
                }
            }
            v
        };
        assert_eq!(strip(before), strip(after));
    }

    #[test]
    fn under_budget_nothing_changes() {
        let before = transcript(&[text(1000), text(1000)]);
        assert_eq!(fit(before.clone(), 20_000), (before, false));
    }

    #[test]
    fn only_as_many_of_the_oldest_results_as_needed_are_stubbed() {
        let all = [text(10_000), text(10_000), text(10_000), text(10_000)];
        let before = transcript(&all);
        let (after, cut) = fit(before.clone(), 25_000);
        assert!(cut);
        assert_eq!(results(&after), [STUB, STUB, &all[2], &all[3]]);
        assert!(STUB.contains("removed to save space") && STUB.contains("again"));
        assert_only_results_changed(&before, &after);
    }

    #[test]
    fn a_result_shorter_than_the_stub_is_left_alone() {
        let before = transcript(&["ok".into(), text(10_000), text(10_000)]);
        let (after, _) = fit(before, 15_000);
        assert_eq!(results(&after), ["ok", STUB, &text(10_000)]);
    }

    #[test]
    fn a_newest_result_over_the_budget_keeps_both_ends_on_character_boundaries() {
        // Three and four byte characters, shifted so both cuts land inside one.
        for shift in 0..8 {
            let pad = "x".repeat(shift);
            let big = format!("BEGIN{pad}{}{pad}END", "\u{4e2d}\u{1f600}".repeat(20_000));
            let before = transcript(&[text(5_000), big.clone()]);
            let (after, cut) = fit(before.clone(), 20_000);
            assert!(cut);
            let kept = results(&after)[1];
            assert_eq!(results(&after)[0], STUB);
            assert!(kept.starts_with("BEGIN") && kept.ends_with("END"));
            assert!(size(&after) <= 20_000, "{}", size(&after));
            assert!(size(&after) > 19_000, "{}", size(&after));
            let (head, rest) = kept.split_once("\n[... ").unwrap();
            let (marker, tail) = rest.split_once(" ...]\n").unwrap();
            let removed: usize = marker.split(' ').next().unwrap().parse().unwrap();
            assert_eq!(head.len() + removed + tail.len(), big.len(), "{marker}");
            assert!(big.starts_with(head) && big.ends_with(tail));
            assert_only_results_changed(&before, &after);
        }
    }

    /// One assistant message that asked for every result at once, after an older step.
    #[test]
    fn results_the_model_has_not_seen_are_shortened_never_stubbed() {
        let mut before = transcript(&[text(10_000)]);
        let list = before.as_array_mut().unwrap();
        list.push(json!({"role": "assistant", "content": null, "tool_calls": [
            {"id": "a"}, {"id": "b"}, {"id": "c"}]}));
        let big = |name: &str| format!("{name}-BEGIN {} {name}-END", text(30_000));
        for (id, content) in [("a", big("a")), ("b", "small".into()), ("c", big("c"))] {
            list.push(json!({"role": "tool", "tool_call_id": id, "content": content}));
        }
        let (after, cut) = fit(before.clone(), 40_000);
        assert!(cut);
        let kept = results(&after);
        assert_eq!((kept[0], kept[2]), (STUB, "small"));
        for (result, name) in [(kept[1], "a"), (kept[3], "c")] {
            assert!(result.starts_with(&format!("{name}-BEGIN")), "{name}");
            assert!(result.ends_with(&format!("{name}-END")), "{name}");
            assert!(result.len() > 18_000, "{name}: {}", result.len());
        }
        assert!(size(&after) <= 40_000, "{}", size(&after));
        assert_only_results_changed(&before, &after);
    }

    #[test]
    fn user_text_over_the_budget_is_sent_whole() {
        let before = json!([{"role": "user", "content": text(50_000)}]);
        assert_eq!(fit(before.clone(), 20_000), (before, false));
    }

    #[test]
    fn when_other_text_fills_the_budget_the_newest_result_is_still_not_stubbed() {
        let mut before = transcript(&[text(10_000), text(100_000)]);
        before[1]["content"] = text(50_000).into();
        let (after, cut) = fit(before.clone(), 20_000);
        assert!(cut);
        assert_eq!(results(&after)[0], STUB);
        let kept = results(&after)[1];
        assert!(
            kept.len() > MIN_KEPT - 500 && kept.len() <= MIN_KEPT,
            "{}",
            kept.len()
        );
        assert_only_results_changed(&before, &after);
    }

    #[test]
    fn messages_that_are_not_a_list_or_have_no_text_result_pass_through() {
        for before in [
            json!(null),
            json!([]),
            json!([{"role": "tool", "tool_call_id": "a", "content": null}]),
        ] {
            assert_eq!(fit(before.clone(), 0), (before, false));
        }
    }

    #[test]
    fn ten_thousand_results_are_trimmed_down_to_the_budget() {
        let before = transcript(&vec![text(200); 10_000]);
        let fixed = size(&before) - 10_000 * 200;
        let (after, cut) = fit(before, fixed + 1_000_000);
        assert!(cut && size(&after) <= fixed + 1_000_000);
        assert_eq!(results(&after)[9_999], text(200));
    }
}
