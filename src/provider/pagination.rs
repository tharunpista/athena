//! Cursor pagination of model discovery: the next-page cursor of a reply, query encoding and
//! the page bounds. Pure: no I/O.

use serde_json::Value;

/// Most pages one discovery follows.
pub const MAX_PAGES: usize = 10;

pub const CYCLE_NOTE: &str = "model list paging stopped: the provider repeated a cursor";
pub const LIMIT_NOTE: &str = "model list paging stopped at the page limit";

/// Body fields that carry an OpenAI-style cursor; the request parameter has the same name.
const TOKEN_FIELDS: [&str; 3] = ["next_page", "next", "next_cursor"];

/// The `(query parameter, cursor)` to request next: Anthropic's `has_more` plus `last_id`
/// (sent as `after_id`), else the first non-empty token field. No other shape is followed.
pub fn next_cursor(body: &Value) -> Option<(&'static str, String)> {
    let non_empty = |v: &Value| v.as_str().filter(|s| !s.is_empty()).map(str::to_owned);
    if body["has_more"] == true {
        return non_empty(&body["last_id"]).map(|id| ("after_id", id));
    }
    TOKEN_FIELDS
        .into_iter()
        .find_map(|name| non_empty(&body[name]).map(|token| (name, token)))
}

/// Percent-encodes everything except RFC 3986 unreserved characters.
pub fn encode_query_value(value: &str) -> String {
    value
        .bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                char::from(b).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}
