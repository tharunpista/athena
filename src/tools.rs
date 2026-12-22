//! Core tools (read_file, write_file, edit_file, grep, list_files, shell), their workspace
//! containment and the mode/approval gate. Tool failures are returned as `error: ...` text for
//! the model; only a blocked approval is a Rust error.

use std::fs;
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
mod approval;
pub(crate) mod process;
mod shell;
pub(crate) mod typeahead;
use approval::*;
use process::shell;
pub(crate) use shell::plain_dir;
use shell::*;
use std::sync::mpsc;
use std::time::{Duration, Instant};
use typeahead::AnswerInput;

use rand::{rngs::OsRng, TryRngCore};
use serde_json::{json, Value};

use crate::cancel::CancelFlag;
use crate::cli::WorkMode;
use crate::error::AppError;
use crate::provider::ToolCall;

pub const READ_CAP: usize = 256 * 1024;
pub const SHELL_TIMEOUT: Duration = Duration::from_secs(60);
const OUTPUT_CAP: usize = 64 * 1024;
const MAX_GREP_RESULTS: usize = 200;
const MAX_LIST_ENTRIES: usize = 500;
const MAX_LINE_CHARS: usize = 300;
const SKIPPED_DIRS: [&str; 3] = [".git", "target", "node_modules"];
const EDITED: &str = "edited 1 occurrence";

/// Everything a tool run needs; the reader and prompt are injected so tests need no terminal.
pub struct ToolCtx<'a> {
    /// Canonicalized workspace root.
    pub root: &'a Path,
    pub mode: WorkMode,
    /// Approval can be asked: answers come from a terminal and questions are shown on one.
    pub stdin_tty: bool,
    pub reader: &'a mut dyn AnswerInput,
    pub prompt: &'a mut dyn Write,
    pub shell_timeout: Duration,
    pub cancel: &'a CancelFlag,
    /// Directories the file tools must never read or write (ATHENA_HOME and `~/.athena`).
    pub protected: &'a [PathBuf],
}

/// OpenAI-compatible function schemas advertised to the model.
pub fn schemas() -> Value {
    let tool = |name: &str, description: &str, properties: Value, required: Value| {
        json!({"type": "function", "function": {"name": name, "description": description,
            "parameters": {"type": "object", "properties": properties, "required": required}}})
    };
    let string = |d: &str| json!({"type": "string", "description": d});
    json!([
        tool(
            "read_file",
            "Read a UTF-8 file in the workspace.",
            json!({"path": string("relative path")}),
            json!(["path"])
        ),
        tool(
            "write_file",
            "Create or overwrite a file in the workspace.",
            json!({"path": string("relative path"), "content": string("full file content")}),
            json!(["path", "content"])
        ),
        tool(
            "edit_file",
            "Replace one exact occurrence of old_string in a file.",
            json!({"path": string("relative path"), "old_string": string("text to replace"),
                "new_string": string("replacement")}),
            json!(["path", "old_string", "new_string"])
        ),
        tool(
            "grep",
            "Literal substring search; prints path:line:text.",
            json!({"pattern": string("literal text"), "path": string("optional relative path")}),
            json!(["pattern"])
        ),
        tool(
            "list_files",
            "List files recursively as workspace-relative paths.",
            json!({"path": string("optional relative directory")}),
            json!([])
        ),
        tool(
            "shell",
            "Run a shell command in the workspace.",
            json!({"command": string("command line")}),
            json!(["command"])
        ),
    ])
}

/// The nearest existing ancestor of `path` (canonicalized, so symlinks are followed) and the
/// not-yet-existing components below it.
fn canonical_prefix(path: &Path) -> Option<(PathBuf, Vec<Component<'_>>)> {
    let mut existing = path;
    let mut tail = Vec::new();
    while !existing.exists() {
        tail.push(existing.components().next_back()?);
        existing = existing.parent()?;
    }
    Some((existing.canonicalize().ok()?, tail))
}

/// Applies the missing tail lexically (`.`/`..`), so a `..` in it cannot climb out of the root.
fn apply_tail(mut resolved: PathBuf, tail: Vec<Component>) -> Option<PathBuf> {
    for part in tail.into_iter().rev() {
        match part {
            Component::Normal(name) => resolved.push(name),
            Component::ParentDir => {
                resolved.pop();
            }
            Component::CurDir => {}
            _ => return None,
        }
    }
    Some(resolved)
}

/// True when any existing component of `path` below `root` is a symlink that is dangling or
/// leaves `root`. Every component is checked with `symlink_metadata`, not only the nearest
/// ancestor, so a dangling link in the middle of a path is caught too.
fn link_escapes(root: &Path, path: &Path) -> bool {
    let mut prefixes: Vec<&Path> = path
        .ancestors()
        .filter(|p| *p != root && p.starts_with(root))
        .collect();
    prefixes.reverse();
    for prefix in prefixes {
        match fs::symlink_metadata(prefix) {
            // A listed entry that does not resolve is dangling (also catches junctions).
            Ok(meta) if meta.file_type().is_symlink() || !prefix.exists() => {
                match prefix.canonicalize() {
                    Ok(target) if target.starts_with(root) => {}
                    _ => return true,
                }
            }
            Ok(_) => {}
            Err(_) => break,
        }
    }
    false
}

fn canonical_lenient(path: &Path) -> Option<PathBuf> {
    let (base, tail) = canonical_prefix(path)?;
    apply_tail(base, tail)
}

/// Resolves `rel` against `root`, rejecting anything outside it, any symlink that dangles or
/// leaves it, and anything inside a `protected` directory (ATHENA_HOME).
fn resolve(root: &Path, protected: &[PathBuf], rel: &str) -> Result<PathBuf, String> {
    let outside = || format!("path `{rel}` is outside the workspace");
    let joined = root.join(rel);
    if link_escapes(root, &joined) {
        return Err(format!(
            "path `{rel}` is a symlink that leaves the workspace"
        ));
    }
    let (base, tail) = canonical_prefix(&joined).ok_or_else(outside)?;
    if !base.starts_with(root) {
        return Err(outside());
    }
    let resolved = apply_tail(base, tail)
        .filter(|r| r.starts_with(root))
        .ok_or_else(outside)?;
    if is_protected(protected, &resolved) {
        return Err(format!("path `{rel}` is a protected location"));
    }
    Ok(resolved)
}

fn is_protected(protected: &[PathBuf], resolved: &Path) -> bool {
    protected
        .iter()
        .filter_map(|p| canonical_lenient(p))
        .any(|p| resolved.starts_with(p))
}

fn arg<'a>(args: &'a Value, key: &str) -> Result<&'a str, String> {
    args[key]
        .as_str()
        .ok_or_else(|| format!("missing string argument `{key}`"))
}

/// How the shell tool starts a command, e.g. `cmd /C`, read from the command it builds.
pub(crate) fn shell_invocation() -> String {
    let command = shell_command("");
    let words = std::iter::once(command.get_program()).chain(command.get_args().take(1));
    let words: Vec<_> = words.map(|w| w.to_string_lossy()).collect();
    words.join(" ")
}

/// A workspace Markdown file read under the file tools' containment, at most `cap` bytes.
/// `Ok(None)` when there is no such entry. A link is followed only to another `.md` file, so
/// `AGENTS.md -> .env` is never read.
pub(crate) fn read_workspace_markdown(
    root: &Path,
    protected: &[PathBuf],
    rel: &str,
    cap: usize,
) -> Result<Option<String>, String> {
    match fs::symlink_metadata(root.join(rel)) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        _ => {
            let path = resolve(root, protected, rel)?;
            if !path
                .extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("md"))
            {
                return Err(format!("`{rel}` does not resolve to a .md file"));
            }
            read_checked(&path, cap as u64, |_| Ok(())).map(Some)
        }
    }
}

/// A FIFO or device (length 0, blocks forever) is refused before the open, which would itself
/// block on a FIFO, and again on the handle. A file that grows cannot exceed the cap.
fn read_text(path: &Path) -> Result<String, String> {
    read_checked(path, READ_CAP as u64, |_| Ok(()))
}

/// Uncapped, for edits: stops at the first NUL byte (binary) or a Ctrl+C.
fn read_whole(path: &Path, cancel: &CancelFlag) -> Result<String, String> {
    read_checked(path, u64::MAX, |chunk| {
        if cancel.is_cancelled() {
            Err("cancelled")
        } else if chunk.contains(&0) {
            Err("binary file (contains NUL bytes)")
        } else {
            Ok(())
        }
    })
}

fn read_checked(
    path: &Path,
    cap: u64,
    check: impl Fn(&[u8]) -> Result<(), &'static str>,
) -> Result<String, String> {
    let io = |e: std::io::Error| format!("cannot read file ({:?})", e.kind());
    if !fs::metadata(path).map_err(io)?.is_file() {
        return Err("not a regular file".into());
    }
    let mut file = fs::File::open(path).map_err(io)?;
    if !file.metadata().map_err(io)?.file_type().is_file() {
        return Err("not a regular file".into());
    }
    let mut bytes = Vec::new();
    let mut chunk = vec![0; 64 * 1024];
    loop {
        let read = match file.read(&mut chunk) {
            Ok(0) => break,
            Ok(read) => read,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(io(e)),
        };
        check(&chunk[..read])?;
        bytes.extend_from_slice(&chunk[..read]);
        if bytes.len() as u64 > cap {
            return Err(format!("file too large (limit {cap} bytes)"));
        }
    }
    String::from_utf8(bytes).map_err(|_| "file is not valid UTF-8".to_owned())
}

fn read_file(root: &Path, protected: &[PathBuf], args: &Value) -> Result<String, String> {
    read_text(&resolve(root, protected, arg(args, "path")?)?)
}

fn write_atomic(path: &Path, content: &str) -> std::io::Result<()> {
    write_atomic_with(path, content, |from, to| fs::rename(from, to))
}

/// Writes a sibling temp file then renames it into place, so a failure never leaves a half-written
/// target. `rename` is injected so tests can make it fail.
fn write_atomic_with(
    path: &Path,
    content: &str,
    rename: impl Fn(&Path, &Path) -> std::io::Result<()>,
) -> std::io::Result<()> {
    let name = path
        .file_name()
        .map_or_else(String::new, |n| n.to_string_lossy().into_owned());
    let mut suffix = [0u8; 8];
    OsRng
        .try_fill_bytes(&mut suffix)
        .map_err(std::io::Error::other)?;
    let temp = path.with_file_name(format!(
        ".{name}.athena-tmp-{:016x}",
        u64::from_le_bytes(suffix)
    ));
    // create_new never opens an existing file or follows a link planted at the name.
    let written = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temp)
        .and_then(|mut file| {
            // Before the content, so a private file is never readable by others, even briefly.
            #[cfg(unix)]
            if let Ok(target) = fs::metadata(path) {
                use std::os::unix::fs::PermissionsExt;
                let mode = target.permissions().mode() & 0o777;
                file.set_permissions(fs::Permissions::from_mode(mode))?;
            }
            file.write_all(content.as_bytes())
        });
    written.and_then(|()| rename(&temp, path)).inspect_err(|_| {
        let _ = fs::remove_file(&temp);
    })
}

fn write_file(root: &Path, protected: &[PathBuf], args: &Value) -> Result<String, String> {
    let path = resolve(root, protected, arg(args, "path")?)?;
    store(&path, arg(args, "content")?)
}

fn store(path: &Path, content: &str) -> Result<String, String> {
    let io = |e: std::io::Error| format!("cannot write file ({:?})", e.kind());
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(io)?;
    }
    write_atomic(path, content).map_err(io)?;
    Ok(format!("wrote {} bytes", content.len()))
}

fn replace_once(text: &str, old: &str, new: &str) -> Result<String, String> {
    match text.matches(old).count() {
        _ if old.is_empty() => Err("old_string is empty".into()),
        0 => Err("old_string not found".into()),
        1 => Ok(text.replacen(old, new, 1)),
        n => Err(format!("old_string occurs {n} times; make it unique")),
    }
}

fn edit_file(
    root: &Path,
    protected: &[PathBuf],
    args: &Value,
    cancel: &CancelFlag,
) -> Result<String, String> {
    let path = resolve(root, protected, arg(args, "path")?)?;
    let (old, new) = (arg(args, "old_string")?, arg(args, "new_string")?);
    let edited = replace_once(&read_whole(&path, cancel)?, old, new)?;
    store(&path, &edited).map(|_| EDITED.to_owned())
}

const WITHHELD: &str = "[name withheld]";

/// A path the scanner flags would make `check_outbound` block the next request and end the run.
fn shown_name(name: String) -> String {
    if crate::scanner::scan(&name).is_empty() {
        name
    } else {
        WITHHELD.into()
    }
}

/// Joins listed names, withholding any that only trip the scanner next to their neighbours.
fn join_names(names: &[String]) -> String {
    let joined = names.join("\n");
    let findings = crate::scanner::scan(&joined);
    if findings.is_empty() {
        return joined;
    }
    let mut start = 0;
    let shown = names.iter().map(|name| {
        let line = start..start + name.len();
        start = line.end + 1;
        let hit = findings
            .iter()
            .any(|f| f.span.start < line.end && line.start < f.span.end);
        if hit {
            WITHHELD
        } else {
            name.as_str()
        }
    });
    shown.collect::<Vec<_>>().join("\n")
}

fn grep(
    root: &Path,
    protected: &[PathBuf],
    args: &Value,
    cancelled: &dyn Fn() -> bool,
) -> Result<String, String> {
    let pattern = arg(args, "pattern")?;
    if pattern.is_empty() {
        return Err("pattern is empty".into());
    }
    let start = resolve(root, protected, args["path"].as_str().unwrap_or("."))?;
    let mut hits: Vec<String> = Vec::new();
    let mut stack = vec![start];
    while let Some(path) = stack.pop() {
        if cancelled() {
            return Err("cancelled".into());
        }
        if is_protected(protected, &path) {
            continue;
        }
        if hits.len() >= MAX_GREP_RESULTS {
            hits.push(format!("... truncated at {MAX_GREP_RESULTS} results"));
            break;
        }
        if path.is_dir() {
            stack.extend(child_paths(&path, cancelled)?.into_iter().rev());
        } else if let Ok(text) = read_text(&path) {
            let rel = path.strip_prefix(root).unwrap_or(&path);
            let rel = shown_name(escape_controls(&rel.to_string_lossy().replace('\\', "/")));
            for (n, line) in text
                .lines()
                .enumerate()
                .filter(|(_, l)| l.contains(pattern))
            {
                let line: String = line.chars().take(MAX_LINE_CHARS).collect();
                hits.push(format!("{rel}:{}:{line}", n + 1));
            }
        }
    }
    Ok(if hits.is_empty() {
        "no matches".into()
    } else {
        hits.join("\n")
    })
}

/// One name per line: control characters and Unicode line breaks cannot forge extra entries.
fn escape_controls(name: &str) -> String {
    let escape = |c: char| match c {
        c if c.is_control() || matches!(c, '\u{2028}' | '\u{2029}') => {
            c.escape_default().to_string()
        }
        c => c.to_string(),
    };
    name.chars().map(escape).collect()
}

fn list_files(
    root: &Path,
    protected: &[PathBuf],
    args: &Value,
    cancelled: &dyn Fn() -> bool,
) -> Result<String, String> {
    let dir = args["path"].as_str().unwrap_or(".");
    let start = resolve(root, protected, dir)?;
    let skipped = |part: Component| {
        let part = part.as_os_str();
        SKIPPED_DIRS.iter().any(|s| {
            if cfg!(windows) {
                part.eq_ignore_ascii_case(s)
            } else {
                part == *s
            }
        })
    };
    // Checked after resolving, so `..` and links cannot disguise where the walk starts.
    if start
        .strip_prefix(root)
        .unwrap_or(&start)
        .components()
        .any(skipped)
    {
        return Err(format!(
            "`{dir}` is not listed: .git, target and node_modules are skipped"
        ));
    }
    // `child_paths` swallows errors, so a file or missing path would otherwise look empty.
    fs::read_dir(&start).map_err(|e| format!("cannot list `{dir}` ({:?})", e.kind()))?;
    let mut files: Vec<String> = Vec::new();
    let mut stack = vec![start];
    while let Some(path) = stack.pop() {
        if cancelled() {
            return Err("cancelled".into());
        }
        if is_protected(protected, &path) {
            continue;
        }
        if path.is_dir() {
            stack.extend(child_paths(&path, cancelled)?.into_iter().rev());
        } else if files.len() == MAX_LIST_ENTRIES {
            files.push(format!("... truncated at {MAX_LIST_ENTRIES} files"));
            break;
        } else {
            let rel = path.strip_prefix(root).unwrap_or(&path).to_string_lossy();
            // Separators first: escaping adds backslashes of its own.
            let rel = rel.replace(std::path::MAIN_SEPARATOR, "/");
            files.push(shown_name(escape_controls(&rel)));
        }
    }
    Ok(if files.is_empty() {
        "no files".into()
    } else {
        join_names(&files)
    })
}

/// Sorted children, skipping symlinks and build/VCS directories. Polls `cancelled` per entry, so a
/// huge directory cannot hold off Ctrl+C.
fn child_paths(dir: &Path, cancelled: &dyn Fn() -> bool) -> Result<Vec<PathBuf>, String> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Ok(Vec::new());
    };
    let mut stopped = false;
    let mut paths: Vec<PathBuf> = entries
        .take_while(|_| {
            stopped = cancelled();
            !stopped
        })
        .flatten()
        .filter(|e| e.file_type().is_ok_and(|t| !t.is_symlink()))
        .filter(|e| !SKIPPED_DIRS.iter().any(|s| e.file_name() == *s))
        .map(|e| e.path())
        .collect();
    if stopped {
        return Err("cancelled".into());
    }
    paths.sort();
    Ok(paths)
}

/// Runs one tool call through the mode gate. Tool failures come back as `error: ...` text;
/// `Err` is reserved for a blocked approval and I/O failure on the prompt.
pub fn execute(ctx: &mut ToolCtx, call: &ToolCall) -> Result<String, AppError> {
    let name = call.name.as_str();
    let mutating = matches!(name, "write_file" | "edit_file" | "shell");
    if !mutating && !matches!(name, "read_file" | "grep" | "list_files") {
        return Ok(format!("error: unknown tool `{name}`"));
    }
    // No argument is required, and some providers then send none at all.
    let raw = match call.arguments.trim() {
        "" if name == "list_files" => "{}",
        _ => &call.arguments,
    };
    let Ok(args) = serde_json::from_str::<Value>(raw) else {
        return Ok("error: arguments are not valid JSON".into());
    };
    let mode = ctx.mode;
    if mutating {
        if mode == WorkMode::Plan {
            return Ok(format!("error: plan mode forbids {name}"));
        }
        // A shell command can do anything, so no mode skips its approval.
        if name == "shell" {
            if let Some(why) = approve(ctx, name, &args)? {
                return Ok(format!("error: {why}"));
            }
        } else if mode == WorkMode::Manual {
            return approve_change(ctx, name, &args);
        }
    }
    let result = match name {
        "read_file" => read_file(ctx.root, ctx.protected, &args),
        "write_file" => write_file(ctx.root, ctx.protected, &args),
        "edit_file" => edit_file(ctx.root, ctx.protected, &args, ctx.cancel),
        "grep" => grep(ctx.root, ctx.protected, &args, &|| {
            ctx.cancel.is_cancelled()
        }),
        "list_files" => list_files(ctx.root, ctx.protected, &args, &|| {
            ctx.cancel.is_cancelled()
        }),
        "shell" => shell(
            ctx.root,
            ctx.protected,
            &args,
            ctx.shell_timeout,
            ctx.cancel,
        ),
        // Fail closed: an allowlisted name without an arm must never reach the shell.
        _ => Err(format!("unknown tool `{name}`")),
    };
    Ok(result.unwrap_or_else(|message| format!("error: {message}")))
}

#[cfg(test)]
mod tests;
