//! Manual-mode approval prompt. The prompt shows what will run, never a shortened or raw-control
//! version of it, so a model cannot hide a second command from the user.

use super::*;

/// Longest command text shown; anything beyond it makes approval impossible (deny only).
const SHOWN_CHARS: usize = 2000;

fn push_visible(out: &mut String, c: char) {
    match c {
        '\n' | '\t' => out.push(c),
        c if c.is_control() && (c as u32) <= 0xff => out.push_str(&format!("\\x{:02x}", c as u32)),
        c if c.is_control() => out.push_str(&format!("\\u{{{:x}}}", c as u32)),
        c => out.push(c),
    }
}

/// The text to show and how many characters did not fit.
fn visible(text: &str) -> (String, usize) {
    let mut out = String::new();
    text.chars()
        .take(SHOWN_CHARS)
        .for_each(|c| push_visible(&mut out, c));
    (out, text.chars().count().saturating_sub(SHOWN_CHARS))
}

fn prompt_text(name: &str, args: &Value) -> (String, usize) {
    let key = if name == "shell" { "command" } else { "path" };
    let (text, hidden) = visible(args[key].as_str().unwrap_or(""));
    let lines = text.lines().count();
    let body = if lines > 1 {
        let listed: String = text.lines().map(|l| format!("\n  | {l}")).collect();
        format!("({lines} lines){listed}\n")
    } else {
        format!("{text} ")
    };
    let note = match hidden {
        0 => String::new(),
        n => format!("[{n} characters hidden; this cannot be approved, it will be denied] "),
    };
    (format!("allow {name} {body}{note}[y/N] "), hidden)
}

/// `Ok(true)` only for `y`/`yes`. Without a terminal the whole run is blocked.
pub(super) fn approve(ctx: &mut ToolCtx, name: &str, args: &Value) -> Result<bool, AppError> {
    if !ctx.stdin_tty {
        let hint = if name == "shell" {
            "shell commands need approval in every mode, so run from a terminal"
        } else {
            "rerun with --mode auto"
        };
        return Err(AppError::ApprovalBlocked(format!(
            "{name} needs approval but stdin is not a terminal; {hint}"
        )));
    }
    let (prompt, hidden) = prompt_text(name, args);
    write!(ctx.prompt, "{prompt}")?;
    ctx.prompt.flush()?;
    if hidden > 0 {
        return Ok(false);
    }
    let mut line = String::new();
    ctx.reader.read_line(&mut line)?;
    Ok(matches!(
        line.trim().to_ascii_lowercase().as_str(),
        "y" | "yes"
    ))
}
