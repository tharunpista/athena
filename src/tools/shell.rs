//! Shell tool command building, environment scrubbing and the protected-path guard.

use super::*;

pub(super) fn shell_command(command: &str) -> Command {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        let mut cmd = Command::new("cmd");
        cmd.arg("/C").raw_arg(command);
        cmd
    }
    #[cfg(not(windows))]
    {
        use std::os::unix::process::CommandExt;
        let mut cmd = Command::new("sh");
        // Own process group, so a timeout can kill the whole tree.
        cmd.arg("-c").arg(command).process_group(0);
        cmd
    }
}

/// Removes credentials from what the child shell inherits.
pub(super) fn scrub_env(cmd: &mut Command) {
    let inherited = std::env::vars_os().map(|(name, _)| name);
    let explicit: Vec<_> = cmd.get_envs().map(|(name, _)| name.to_owned()).collect();
    for name in inherited.chain(explicit) {
        if is_sensitive_name(&name.to_string_lossy()) {
            cmd.env_remove(name);
        }
    }
}

const SENSITIVE_SUFFIXES: [&str; 6] = [
    "_KEY",
    "_TOKEN",
    "_SECRET",
    "_PASSWORD",
    "_CREDENTIAL",
    "_PAT",
];
const SENSITIVE_PARTS: [&str; 10] = [
    "ACCESS_KEY",
    "APIKEY",
    "PASSWD",
    "PASSPHRASE",
    "PASS",
    "DATABASE_URL",
    "DSN",
    "PRIVATE_KEY",
    "CREDENTIALS",
    "SESSION_TOKEN",
];
const SENSITIVE_EXACT: [&str; 9] = [
    "ATHENA_VAULT_PASSPHRASE",
    "ATHENA_HOME",
    "GITHUB_PAT",
    "TOKEN",
    "PASSWORD",
    "SECRET",
    "KEY",
    "API_KEY",
    "AUTH",
];

/// Case-insensitive, because Windows variable names are. This is a name blocklist, so it errs
/// toward removing: `PASS` also drops names such as `COMPASS`.
pub(super) fn is_sensitive_name(name: &str) -> bool {
    let name = name.to_ascii_uppercase();
    SENSITIVE_EXACT.contains(&name.as_str())
        || SENSITIVE_SUFFIXES.iter().any(|s| name.ends_with(s))
        || SENSITIVE_PARTS.iter().any(|p| name.contains(p))
}

/// Lowercase, `/` separators, no `\\?\` prefix and no doubled slashes, so spelling variants of
/// one path compare equal.
pub(super) fn norm(text: &str) -> String {
    let mut out = text.to_lowercase().replace('\\', "/");
    out = out.replace("//?/", "");
    while out.contains("//") {
        out = out.replace("//", "/");
    }
    out
}

pub(super) fn is_name_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

/// The variable reference starting at `chars[i]` (`None` when it is not one) and its length.
fn reference_at(chars: &[char], i: usize) -> (Option<String>, usize) {
    let name_at = |from: usize| {
        chars[from..]
            .iter()
            .take_while(|c| is_name_char(**c))
            .count()
    };
    match chars[i] {
        '%' if name_at(i + 1) > 0 && chars.get(i + 1 + name_at(i + 1)) == Some(&'%') => {
            let n = name_at(i + 1);
            (Some(chars[i + 1..i + 1 + n].iter().collect()), n + 2)
        }
        '$' if chars.get(i + 1) == Some(&'{') => match chars[i..].iter().position(|c| *c == '}') {
            Some(end) => (Some(chars[i + 2..i + end].iter().collect()), end + 1),
            None => (None, 1),
        },
        '$' => {
            let head: String = chars[i..chars.len().min(i + 5)].iter().collect();
            let skip = if head.eq_ignore_ascii_case("$env:") {
                5
            } else {
                1
            };
            let n = name_at(i + skip);
            (
                (n > 0).then(|| chars[i + skip..i + skip + n].iter().collect()),
                skip + n,
            )
        }
        '~' if i == 0 || chars[i - 1].is_whitespace() || "\"'=".contains(chars[i - 1]) => {
            (Some("~".to_owned()), 1)
        }
        _ => (None, 1),
    }
}

/// Replaces `%NAME%`, `$NAME`, `${NAME}`, `$env:NAME` and a leading `~` with their values.
/// References that do not resolve stay as written.
pub(super) fn expand_env(command: &str, env: &dyn Fn(&str) -> Option<String>) -> String {
    let chars: Vec<char> = command.chars().collect();
    let (mut out, mut i) = (String::new(), 0);
    while i < chars.len() {
        let (name, used) = reference_at(&chars, i);
        let value = name.as_deref().and_then(|n| match n {
            "~" => env("USERPROFILE").or_else(|| env("HOME")),
            n => env(n),
        });
        match value {
            Some(v) => out.push_str(&v),
            None => out.extend(&chars[i..i + used]),
        }
        i += used;
    }
    out
}

/// `.` and `..` applied without touching the disk.
pub(super) fn lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for part in path.components() {
        match part {
            Component::ParentDir => {
                out.pop();
            }
            Component::CurDir => {}
            other => out.push(other),
        }
    }
    out
}

pub(super) fn inside(candidate: &Path, guard: &str) -> bool {
    let c = norm(&plain_dir(candidate).to_string_lossy());
    c == guard || c.starts_with(&format!("{guard}/"))
}

pub(super) const SHELL_REFUSED: &str =
    "command refuses to touch a protected location (ATHENA_HOME or ~/.athena)";

/// Why a command must not run: it names ATHENA_HOME, spells a protected directory (any slash style
/// or case, after environment expansion), or has an argument that resolves into one, including
/// through a symlink or junction. This is a string check: a command that builds its path at run
/// time (variable concatenation, globs, a script it writes first) is not seen.
pub(super) fn shell_blocked(
    command: &str,
    root: &Path,
    protected: &[PathBuf],
    env: &dyn Fn(&str) -> Option<String>,
) -> Option<String> {
    let expanded = expand_env(command, env);
    let text = [norm(command), norm(&expanded)];
    if text[0].contains("athena_home") {
        return Some(SHELL_REFUSED.into());
    }
    let guards: Vec<String> = protected
        .iter()
        .flat_map(|p| [Some(p.clone()), canonical_lenient(p)])
        .flatten()
        .map(|p| norm(&plain_dir(&p).to_string_lossy()))
        .filter(|g| !g.is_empty())
        .collect();
    if guards
        .iter()
        .any(|g| text.iter().any(|t| t.contains(g.as_str())))
    {
        return Some(SHELL_REFUSED.into());
    }
    let separators = |c: char| c.is_whitespace() || "\"'<>|&;()=,".contains(c);
    let reaches = expanded
        .split(separators)
        .filter(|t| !t.is_empty())
        .any(|token| {
            let full = root.join(token);
            let resolved = [Some(lexical(&full)), canonical_lenient(&full)];
            resolved
                .iter()
                .flatten()
                .any(|c| guards.iter().any(|g| inside(c, g)))
        });
    reaches.then(|| SHELL_REFUSED.into())
}

/// Strips the `\\?\` verbatim prefix `canonicalize` adds on Windows; cmd.exe mishandles it.
pub(super) fn plain_dir(root: &Path) -> PathBuf {
    let text = root.to_string_lossy();
    match text.strip_prefix(r"\\?\") {
        Some(rest) if !rest.starts_with("UNC") => PathBuf::from(rest),
        _ => root.to_path_buf(),
    }
}
