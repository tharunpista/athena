//! Untrusted text on its way to a terminal.

/// A control or bidi character: a terminal may obey it instead of showing it.
pub(crate) fn is_hidden(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{61c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

/// Rendered JSON with its hidden characters `\u`-escaped, so it parses to the same values. Only
/// strings can hold them, apart from the newlines of pretty output, which stay.
pub(crate) fn escape_json(json: &str) -> String {
    let mut shown = String::with_capacity(json.len());
    for c in json.chars() {
        if is_hidden(c) && c != '\n' {
            // Every hidden character is in the BMP, so one `\uXXXX` holds it.
            shown.push_str(&format!("\\u{:04x}", u32::from(c)));
        } else {
            shown.push(c);
        }
    }
    shown
}
