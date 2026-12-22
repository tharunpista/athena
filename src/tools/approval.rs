//! Manual-mode approval prompt. The prompt shows what will run or change, never a shortened or
//! raw-control version of it, so a model cannot hide a second command or edit from the user.

use super::*;

use std::collections::HashSet;

/// Starts every prompt: an SGR reset, so colour or conceal left by streamed model text cannot
/// disguise it, and a new line, so that text cannot read as the beginning of it.
const PROMPT_START: &str = "\x1b[0m\n";
/// Blank runs this many columns wide (a tab counts 8) are shown as a count, because padding can
/// soft-wrap text into what looks like another row of the prompt.
const LONG_BLANK: usize = 32;
/// Unix cannot count a line that has no Enter yet, yet discards it, so it cannot know whether it
/// dropped anything and says this every time.
const DISCARD_WARNING: &str = if cfg!(unix) {
    "[anything typed before this question is discarded]\n"
} else {
    ""
};
/// Bytes written between Ctrl+C checks.
const PRINT_CHUNK: usize = 4096;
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

fn push_blanks(out: &mut String, run: &mut String) {
    let tabs = run.matches('\t').count();
    let spaces = run.len() - tabs;
    match (spaces, tabs) {
        _ if spaces + tabs * 8 < LONG_BLANK => out.push_str(run),
        (_, 0) => out.push_str(&format!("[{spaces} spaces]")),
        (0, _) => out.push_str(&format!("[{tabs} tabs]")),
        _ => out.push_str(&format!("[{spaces} spaces, {tabs} tabs]")),
    }
    run.clear();
}

/// The text to show and how many characters did not fit.
fn visible(text: &str, limit: usize) -> (String, usize) {
    let (mut out, mut blanks) = (String::new(), String::new());
    for c in text.chars().take(limit) {
        if c == ' ' || c == '\t' {
            blanks.push(c);
        } else {
            push_blanks(&mut out, &mut blanks);
            push_visible(&mut out, c);
        }
    }
    push_blanks(&mut out, &mut blanks);
    (out, text.chars().count().saturating_sub(limit))
}

/// A path on one line between quotes, so it cannot forge an arrow or lines of the change.
fn quoted(path: &str) -> String {
    let escaped = path
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\x0a")
        .replace('\t', "\\x09");
    format!("\"{}\"", visible(&escaped, usize::MAX).0)
}

/// The path as given, followed by the file it really is when that is spelled differently.
fn target_label(root: &Path, given: &str, resolved: &Path) -> String {
    let real = resolved.strip_prefix(root).unwrap_or(resolved);
    let real = real.to_string_lossy();
    // `\` is a separator only on Windows; elsewhere it is part of a name.
    let real = if cfg!(windows) {
        real.replace('\\', "/")
    } else {
        real.into_owned()
    };
    if real == given {
        quoted(given)
    } else {
        format!("{} -> {}", quoted(given), quoted(&real))
    }
}

/// The first differing line index, then the removed and added lines between the common prefix and
/// suffix. Lines keep their ending, so a CRLF or final-newline change still shows.
fn changed_lines<'a>(old: &'a str, new: &'a str) -> (usize, Vec<&'a str>, Vec<&'a str>) {
    let mut a: Vec<&str> = old.split_inclusive('\n').collect();
    let mut b: Vec<&str> = new.split_inclusive('\n').collect();
    let head = a.iter().zip(&b).take_while(|(x, y)| x == y).count();
    let tail = a[head..]
        .iter()
        .rev()
        .zip(b[head..].iter().rev())
        .take_while(|(x, y)| x == y)
        .count();
    a.truncate(a.len() - tail);
    b.truncate(b.len() - tail);
    (head, a.split_off(head), b.split_off(head))
}

/// Tabs as the terminal draws them in a change line, which starts at column 4 (after `  - `).
fn expand_tabs(text: &str) -> String {
    let mut column = 4;
    let mut out = String::new();
    for c in text.chars() {
        let (drawn, times) = match c {
            '\t' => (' ', 8 - column % 8),
            c => (c, 1),
        };
        out.extend(std::iter::repeat_n(drawn, times));
        column += times;
    }
    out
}

/// True when an added line differs from every removed line yet reads like one of them on screen.
fn look_alike(removed: &[&str], added: &[&str]) -> bool {
    // A missing final newline is marked on screen, so it counts as a visible difference.
    let shown = |line: &str| {
        let text = expand_tabs(visible(line, usize::MAX).0.trim_end());
        (text, line.ends_with('\n'))
    };
    let raw: HashSet<&str> = removed.iter().copied().collect();
    let seen: HashSet<(String, bool)> = removed.iter().map(|l| shown(l)).collect();
    added
        .iter()
        .any(|l| !raw.contains(l) && seen.contains(&shown(l)))
}

/// Writes in pieces so a Ctrl+C stops a long change; `false` when it did.
fn print(ctx: &mut ToolCtx, text: &str) -> Result<bool, AppError> {
    let mut rest = text;
    while !rest.is_empty() {
        if ctx.cancel.is_cancelled() {
            return Ok(false);
        }
        let mut end = rest.len().min(PRINT_CHUNK);
        while !rest.is_char_boundary(end) {
            end -= 1;
        }
        let (now, later) = rest.split_at(end);
        ctx.prompt.write_all(now.as_bytes())?;
        rest = later;
    }
    Ok(true)
}

/// Prints the change line by line. Returns the added and removed line counts, and whether some
/// lines only look alike.
fn print_change(
    ctx: &mut ToolCtx,
    old: Option<&str>,
    new: &str,
) -> Result<(usize, usize, bool), AppError> {
    if old == Some(new) {
        print(ctx, "  (no changes)\n")?;
        return Ok((0, 0, false));
    }
    if old.is_none() && new.is_empty() {
        print(ctx, "  (empty)\n")?;
        return Ok((0, 0, false));
    }
    let (head, removed, added) = changed_lines(old.unwrap_or(""), new);
    print(ctx, &format!("  @@ line {} @@\n", head + 1))?;
    for (sign, lines) in [('-', &removed), ('+', &added)] {
        for line in lines {
            let end = if line.ends_with('\n') {
                ""
            } else {
                "\n  \\ no newline at end of file\n"
            };
            let shown = visible(line, usize::MAX).0;
            if !print(ctx, &format!("  {sign} {shown}{end}"))? {
                return Ok((0, 0, false));
            }
        }
    }
    Ok((added.len(), removed.len(), look_alike(&removed, &added)))
}

/// The lines shown above the question, the question itself, and how much did not fit.
fn prompt_text(name: &str, args: &Value) -> (String, String, usize) {
    let command = args["command"].as_str().unwrap_or("");
    let (text, hidden) = visible(command, SHOWN_CHARS);
    if !command.contains('\n') {
        return (PROMPT_START.into(), format!("allow {name} {text} "), hidden);
    }
    // Named again at the question, because many lines can scroll the start out of view.
    let question = format!("allow {name} ({} lines) ", command.lines().count());
    let listed: String = text.lines().map(|l| format!("  | {l}\n")).collect();
    let body = format!("{PROMPT_START}{}\n{listed}", question.trim_end());
    (body, question, hidden)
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
        "{name} needs approval, which requires stdin and stderr to both be terminals; {hint}"
    )))
}

/// Prints `body` and `question`, then discards input typed before that moment, asking once more if
/// there was any. Returns `None` only for `y`/`yes` typed afterwards, else why the call is refused. Never approves when part of
/// the text was `hidden` or after a Ctrl+C.
fn ask(
    ctx: &mut ToolCtx,
    name: &str,
    (body, question): (&str, &str),
    hidden: usize,
) -> Result<Option<String>, AppError> {
    let denied = Some(format!("user denied {name}"));
    if !print(ctx, body)? {
        return Ok(denied);
    }
    if hidden > 0 {
        let note =
            format!("[{hidden} characters hidden; this cannot be approved, it will be denied] ");
        print(ctx, &format!("{question}{note}[y/N] "))?;
        ctx.prompt.flush()?;
        return Ok(denied);
    }
    let asked = format!("{question}[y/N] ");
    if !print(ctx, &format!("{DISCARD_WARNING}{asked}"))? {
        return Ok(denied);
    }
    ctx.prompt.flush()?;
    // Only now that the question is on screen, so nothing typed before it can answer.
    match ctx.reader.discard_pending() {
        Ok(false) => {}
        Ok(true) => {
            let notice = "[input typed before this question was discarded]";
            if !print(ctx, &format!("\n{notice}\n{asked}"))? {
                return Ok(denied);
            }
            ctx.prompt.flush()?;
        }
        Err(e) => {
            let why = format!("cannot discard earlier input ({e})");
            print(ctx, &format!("\n{why}; {name} denied\n"))?;
            return Ok(Some(format!("{why}, so {name} was denied")));
        }
    }
    let mut line = String::new();
    ctx.reader.read_line(&mut line)?;
    let yes = matches!(line.trim().to_ascii_lowercase().as_str(), "y" | "yes");
    Ok(denied.filter(|_| !yes || ctx.cancel.is_cancelled()))
}

/// Approval for a shell command: `None` when approved, else why not.
pub(super) fn approve(
    ctx: &mut ToolCtx,
    name: &str,
    args: &Value,
) -> Result<Option<String>, AppError> {
    require_terminal(ctx, name)?;
    let (body, question, hidden) = prompt_text(name, args);
    ask(ctx, name, (&body, &question), hidden)
}

/// The text now at a resolved path, `None` when nothing is there.
fn current(path: &Path, cancel: &CancelFlag) -> Result<Option<String>, String> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        // Checked before opening: a directory or FIFO must not be opened at all.
        Ok(meta) if !meta.is_file() => Err("not a regular file".into()),
        _ => read_whole(path, cancel).map(Some),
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

/// Run just before writing: the target must still be the file, and hold the text, that was shown.
pub(super) fn recheck(
    root: &Path,
    protected: &[PathBuf],
    rel: &str,
    path: &Path,
    old: &Option<String>,
    cancel: &CancelFlag,
) -> Result<(), String> {
    // shortcut: a change landing between this check and the rename is still overwritten; closing
    // that needs file locking.
    let unchanged = resolve(root, protected, rel).is_ok_and(|now| now == path)
        && current(path, cancel).is_ok_and(|now| now == *old);
    // Checked first: a Ctrl+C also makes the re-read fail.
    if cancel.is_cancelled() {
        return Err("cancelled".into());
    }
    if !unchanged {
        return Err(format!(
            "`{rel}` changed since approval; nothing was written"
        ));
    }
    Ok(())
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
    let shown = target_label(ctx.root, rel, &path);
    let old = match current(&path, ctx.cancel) {
        Ok(old) => old,
        Err(_) if ctx.cancel.is_cancelled() => return error("cancelled".into()),
        Err(why) => {
            print(
                ctx,
                &format!("{PROMPT_START}cannot show {shown}: {why}; {name} denied\n"),
            )?;
            return error(format!("cannot show `{rel}` ({why}), so {name} was denied"));
        }
    };
    let new = match proposed(name, args, old.as_deref()) {
        Ok(new) => new,
        Err(message) => return error(message),
    };
    let tag = if old.is_none() { " (new file)" } else { "" };
    print(ctx, &format!("{PROMPT_START}{name} {shown}{tag}\n"))?;
    let (added, removed, alike) = print_change(ctx, old.as_deref(), &new)?;
    let note = if alike {
        "note: some removed and added lines look the same but differ (a real control character \
         against its escape text, tabs against spaces, or trailing blanks)\n"
    } else {
        ""
    };
    // The summary comes last, so it is still on screen after a long change scrolls by.
    let question = format!("{note}allow {name} {shown} (+{added} -{removed}) ");
    let refused = ask(ctx, name, ("", &question), 0)?;
    if ctx.cancel.is_cancelled() {
        return error("cancelled".into());
    }
    if let Some(why) = refused {
        return error(why);
    }
    if let Err(message) = recheck(ctx.root, ctx.protected, rel, &path, &old, ctx.cancel) {
        return error(message);
    }
    match store(&path, &new) {
        Ok(_) if name == "edit_file" => Ok(EDITED.into()),
        Ok(written) => Ok(written),
        Err(message) => error(message),
    }
}
