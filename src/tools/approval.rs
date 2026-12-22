//! Manual-mode approval prompt. The prompt shows what will run or change, never a shortened or
//! raw-control version of it, so a model cannot hide a second command or edit from the user.

use super::*;

/// Longest command text shown; anything beyond it makes approval impossible (deny only).
const SHOWN_CHARS: usize = 2000;

/// Characters that draw as nothing or as a plain space, or that reorder the text around them.
fn is_invisible(c: char) -> bool {
    (c.is_whitespace() && !c.is_ascii())
        || matches!(c,
            '\u{ad}' | '\u{34f}' | '\u{600}'..='\u{605}' | '\u{61c}' | '\u{6dd}' | '\u{70f}'
            | '\u{890}'..='\u{891}' | '\u{8e2}' | '\u{115f}'..='\u{1160}'
            | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}'
            | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
            | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}' | '\u{fff0}'..='\u{fffb}'
            | '\u{110bd}' | '\u{110cd}' | '\u{13430}'..='\u{1345f}'
            | '\u{1bca0}'..='\u{1bca3}' | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}')
}

fn push_visible(out: &mut String, c: char) {
    match c {
        '\n' | '\t' => out.push(c),
        c if c.is_control() || is_invisible(c) => match c as u32 {
            n @ 0..=0xff => out.push_str(&format!("\\x{n:02x}")),
            n => out.push_str(&format!("\\u{{{n:x}}}")),
        },
        c => out.push(c),
    }
}

/// The text to show and how many characters did not fit.
fn visible(text: &str, limit: usize) -> (String, usize) {
    let mut out = String::new();
    text.chars()
        .take(limit)
        .for_each(|c| push_visible(&mut out, c));
    (out, text.chars().count().saturating_sub(limit))
}

/// A path on one line, so it cannot forge lines of the change shown below it.
fn visible_path(path: &str) -> String {
    let (text, _) = visible(path, usize::MAX);
    text.replace('\n', "\\x0a").replace('\t', "\\x09")
}

/// The lines between the common prefix and suffix, removed ones first. Lines keep their ending,
/// so a CRLF or final-newline change still shows. Also returns the added and removed line counts.
fn diff(old: Option<&str>, new: &str) -> (String, usize, usize) {
    if old == Some(new) {
        return ("(no changes)\n".into(), 0, 0);
    }
    if old.is_none() && new.is_empty() {
        return ("(empty)\n".into(), 0, 0);
    }
    let a: Vec<&str> = old.unwrap_or("").split_inclusive('\n').collect();
    let b: Vec<&str> = new.split_inclusive('\n').collect();
    let head = a.iter().zip(&b).take_while(|(x, y)| x == y).count();
    let tail = a[head..]
        .iter()
        .rev()
        .zip(b[head..].iter().rev())
        .take_while(|(x, y)| x == y)
        .count();
    let mut out = format!("@@ line {} @@\n", head + 1);
    for (sign, lines) in [('-', &a), ('+', &b)] {
        for line in &lines[head..lines.len() - tail] {
            let end = if line.ends_with('\n') {
                ""
            } else {
                "\n\\ no newline at end of file\n"
            };
            out.push_str(&format!("{sign} {line}{end}"));
        }
    }
    (out, b.len() - head - tail, a.len() - head - tail)
}

fn prompt_text(name: &str, args: &Value) -> (String, usize) {
    let (text, hidden) = visible(args["command"].as_str().unwrap_or(""), SHOWN_CHARS);
    let lines = text.lines().count();
    let body = if lines > 1 {
        let listed: String = text.lines().map(|l| format!("\n  | {l}")).collect();
        format!("({lines} lines){listed}\n")
    } else {
        format!("{text} ")
    };
    (format!("allow {name} {body}"), hidden)
}

/// Without a terminal the whole run is blocked.
fn require_terminal(ctx: &ToolCtx, name: &str) -> Result<(), AppError> {
    if ctx.stdin_tty {
        return Ok(());
    }
    let hint = if name == "shell" {
        "shell commands need approval in every mode, so run from a terminal"
    } else {
        "rerun with --mode auto"
    };
    Err(AppError::ApprovalBlocked(format!(
        "{name} needs approval but stdin is not a terminal; {hint}"
    )))
}

/// `Ok(true)` only for `y`/`yes`, and never when part of the text was `hidden`.
fn ask(ctx: &mut ToolCtx, text: &str, hidden: usize) -> Result<bool, AppError> {
    let note = match hidden {
        0 => String::new(),
        n => format!("[{n} characters hidden; this cannot be approved, it will be denied] "),
    };
    write!(ctx.prompt, "{text}{note}[y/N] ")?;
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

/// Approval for a shell command.
pub(super) fn approve(ctx: &mut ToolCtx, name: &str, args: &Value) -> Result<bool, AppError> {
    require_terminal(ctx, name)?;
    let (text, hidden) = prompt_text(name, args);
    ask(ctx, &text, hidden)
}

/// The text now at a resolved path, `None` when nothing is there.
fn current(path: &Path) -> Result<Option<String>, String> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        // Checked before opening: a directory or FIFO must not be opened at all.
        Ok(meta) if !meta.is_file() => Err("not a regular file".into()),
        // No size cap: the change is always shown whole.
        _ => read_text_capped(path, u64::MAX).map(Some),
    }
}

/// The full content the file would have after the call.
fn proposed(name: &str, args: &Value, old: Option<&str>) -> Result<String, String> {
    if name == "write_file" {
        return arg(args, "content").map(str::to_owned);
    }
    let (from, to) = (arg(args, "old_string")?, arg(args, "new_string")?);
    let text = old.ok_or("cannot read file (NotFound)")?;
    replace_once(text, from, to)
}

/// Manual-mode `write_file`/`edit_file`: shows the change, asks, and writes exactly what was shown.
pub(super) fn approve_change(
    ctx: &mut ToolCtx,
    name: &str,
    args: &Value,
) -> Result<String, AppError> {
    require_terminal(ctx, name)?;
    let error = |message: String| Ok(format!("error: {message}"));
    // Containment comes first, so a file the tools may not touch is never read or shown.
    let target =
        arg(args, "path").and_then(|rel| Ok((rel, resolve(ctx.root, ctx.protected, rel)?)));
    let (rel, path) = match target {
        Ok(target) => target,
        Err(message) => return error(message),
    };
    let old = match current(&path) {
        Ok(old) => old,
        Err(why) => {
            let shown = visible_path(rel);
            writeln!(ctx.prompt, "cannot show {shown}: {why}; {name} denied")?;
            return error(format!("cannot show `{rel}` ({why}), so {name} was denied"));
        }
    };
    let new = match proposed(name, args, old.as_deref()) {
        Ok(new) => new,
        Err(message) => return error(message),
    };
    let (body, added, removed) = diff(old.as_deref(), &new);
    let (body, _) = visible(&body, usize::MAX);
    let shown = visible_path(rel);
    let tag = if old.is_none() { " (new file)" } else { "" };
    let listed: String = body.lines().map(|l| format!("  {l}\n")).collect();
    // The summary comes last, so it is still on screen after a long change scrolls by.
    let text = format!("{name} {shown}{tag}\n{listed}allow {name} {shown} (+{added} -{removed}) ");
    if !ask(ctx, &text, 0)? {
        return error(format!("user denied {name}"));
    }
    // shortcut: a change landing between this check and the rename is still overwritten; closing
    // that needs file locking.
    let unchanged = resolve(ctx.root, ctx.protected, rel).is_ok_and(|now| now == path)
        && current(&path).is_ok_and(|now| now == old);
    if !unchanged {
        return error(format!(
            "`{rel}` changed since approval; nothing was written"
        ));
    }
    match store(&path, &new) {
        Ok(_) if name == "edit_file" => Ok(EDITED.into()),
        Ok(written) => Ok(written),
        Err(message) => error(message),
    }
}
