//! Subscription access through a vendor's own official CLI. Athena never holds, reads or derives a
//! secret for such an account: it runs the CLI the user installed and signed in to, with a
//! scrubbed environment, and takes the reply text. Asking for a raw key or bearer token is
//! refused (`AuthError::UnsupportedOperation`).
//!
//! The argument lists below are data. On the development machine `claude auth status`, `claude -p`,
//! `codex login status` and `codex exec -` were confirmed in the CLIs' own `--help`; the model
//! flags, the codex `--sandbox read-only` value and everything for `gemini` (not installed there)
//! were not confirmed. Change a list here if a vendor changes its flags.

use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use super::{AuthError, AuthProviderId, AuthStatus};
use crate::cancel::CancelFlag;
#[cfg(test)]
use crate::config::SecretString;
use crate::error::AppError;
use crate::scanner;
use crate::tools::process::{run_program, Interrupted};

/// How long a status check may take.
pub const STATUS_TIMEOUT: Duration = Duration::from_secs(20);
/// How long one delegated turn may take.
pub const TURN_TIMEOUT: Duration = Duration::from_secs(300);
const MAX_MODEL_NAME: usize = 128;

/// What a subscription account can and cannot do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthCapabilities {
    pub supports_raw_api_key: bool,
    pub supports_token_refresh: bool,
    pub supports_cli_delegation: bool,
}

impl AuthCapabilities {
    pub const CLI_SUBSCRIPTION: Self = Self {
        supports_raw_api_key: false,
        supports_token_refresh: false,
        supports_cli_delegation: true,
    };

    /// A subscription has no raw key or bearer token to give, whoever asks.
    #[cfg(test)]
    pub fn extract_secret(&self) -> Result<SecretString, AuthError> {
        Err(AuthError::UnsupportedOperation)
    }
}

/// One official CLI: fixed binary name and fixed argument lists. Nothing here comes from input.
#[derive(Debug)]
pub struct CliAdapter {
    pub provider: &'static str,
    pub binary: &'static str,
    /// Exits 0 only while the user is signed in.
    pub status_args: &'static [&'static str],
    /// Reads the prompt on stdin and prints the reply on stdout.
    pub turn_args: &'static [&'static str],
    pub model_flag: Option<&'static str>,
    /// The command the user runs to sign in; shown, never run. `None`: the CLI is not offered.
    pub signin: Option<&'static str>,
    /// Models a fresh connection is entitled to: exact names, or a prefix ending in `*`.
    pub models: &'static [&'static str],
    /// Concrete model names this CLI is known to accept. Listings show only these (and exact
    /// entitlement names), never a pattern. shortcut: a CLI with no verified names lists none and
    /// the user types an exact name, to be upgraded once its names are checked.
    pub known: &'static [&'static str],
    /// A file the CLI writes when a sign-in succeeds. Checked for existence before the status
    /// command runs; `None` leaves the status command as the only authority.
    pub login_file: Option<LoginFile>,
}

/// Where a CLI keeps its sign-in file: under the directory named by `home_var` when that is set,
/// else under the user's home. Only existence is ever checked; the file is never read.
#[derive(Debug)]
pub struct LoginFile {
    pub home_var: &'static str,
    pub dir: &'static str,
    pub file: &'static str,
}

/// Spellings a user may type for a subscription provider, mapped to the canonical provider id.
/// They apply to subscription commands only (`auth subscription` and `/connect`), never to `-m`
/// or the policy commands.
const PROVIDER_ALIASES: [(&str, &str); 3] = [
    ("claude", "anthropic"),
    ("codex", "openai"),
    ("google", "gemini"),
];

/// The subscription providers a user may name, for error messages.
pub const SUBSCRIPTION_PROVIDERS: &str = "claude (anthropic), codex (openai), gemini (google)";

/// The canonical provider id for a name the user typed, in any case. Unknown names come back
/// unchanged.
pub fn canonical_provider(name: &str) -> &str {
    PROVIDER_ALIASES
        .iter()
        .find(|(alias, _)| alias.eq_ignore_ascii_case(name))
        .map_or(name, |(_, canonical)| canonical)
}

/// The error for a provider that has no official CLI route, naming the ones that do.
pub fn unsupported_provider(name: &str) -> AppError {
    config(format!(
        "no subscription CLI for `{name}`: use one of {SUBSCRIPTION_PROVIDERS}"
    ))
}

pub static ADAPTERS: [CliAdapter; 3] = [
    CliAdapter {
        provider: "anthropic",
        binary: "claude",
        status_args: &["auth", "status"],
        turn_args: &["-p"],
        model_flag: Some("--model"),
        signin: Some("claude auth login --claudeai"),
        models: &["claude-*"],
        known: &[
            "claude-fable-5-2",
            "claude-opus-5-5",
            "claude-sonnet-5-5",
            "claude-haiku-5-5",
        ],
        login_file: None,
    },
    CliAdapter {
        provider: "openai",
        binary: "codex",
        status_args: &["login", "status"],
        turn_args: &[
            "exec",
            "--skip-git-repo-check",
            "--sandbox",
            "read-only",
            "-",
        ],
        model_flag: Some("-m"),
        signin: Some("codex login"),
        models: &["gpt-*", "o3*", "o4*", "codex-*"],
        // Names from the Codex CLI docs and their mirrors (`codex -m gpt-5.5`); confirm against
        // the official models page before relying on the exact list.
        known: &["gpt-5.5", "gpt-5.3-codex"],
        login_file: None,
    },
    CliAdapter {
        provider: "gemini",
        binary: "gemini",
        status_args: &["--version"],
        turn_args: &["-p", "Answer the request on stdin."],
        model_flag: Some("-m"),
        signin: Some("gemini"),
        models: &["gemini-*"],
        // Names from the Gemini CLI model docs and their mirrors (`gemini -m gemini-2.5-pro`);
        // confirm against the official model selection page before relying on the exact list.
        known: &[
            "gemini-2.5-pro",
            "gemini-2.5-flash",
            "gemini-2.5-flash-lite",
            "gemini-3-pro-preview",
        ],
        // shortcut: the file location is assumed from the CLI's default layout (`~/.gemini`) and
        // is not verified: the CLI is not installed on the development machine.
        login_file: Some(LoginFile {
            home_var: "GEMINI_CLI_HOME",
            dir: ".gemini",
            file: "oauth_creds.json",
        }),
    },
];

/// The adapter for a provider; any other provider has no official CLI route.
pub fn adapter_for<'a>(
    adapters: &'a [CliAdapter],
    provider: &AuthProviderId,
) -> Result<&'a CliAdapter, AuthError> {
    adapters
        .iter()
        .find(|a| a.provider == provider.as_str())
        .ok_or(AuthError::UnsupportedOperation)
}

/// Secret-free record of what a subscription entitles. `handle` is the non-sensitive account
/// name; `usage_note` is free text the user can read, never a quota fetched from a private API.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubscriptionEntitlement {
    pub handle: String,
    pub plan: String,
    pub models: Vec<String>,
    pub usage_note: String,
    pub expires_at: Option<u64>,
    pub status: AuthStatus,
}

fn valid_model_name(model: &str) -> bool {
    let mut chars = model.chars();
    chars.next().is_some_and(|c| c.is_ascii_alphanumeric())
        && model.len() <= MAX_MODEL_NAME
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':' | '/'))
}

fn allows(pattern: &str, model: &str) -> bool {
    pattern
        .strip_suffix('*')
        .map_or(pattern == model, |prefix| model.starts_with(prefix))
}

/// The names a user may select for this subscription: exact entitlement names, and the CLI's known
/// concrete names that an entitlement pattern covers. A pattern itself is never listed.
pub fn listed_models(
    adapters: &[CliAdapter],
    provider: &AuthProviderId,
    ent: &SubscriptionEntitlement,
) -> Vec<String> {
    let Some(adapter) = adapters.iter().find(|a| a.provider == provider.as_str()) else {
        return Vec::new();
    };
    let mut listed: Vec<String> = Vec::new();
    for pattern in &ent.models {
        if !pattern.ends_with('*') {
            push_unique(&mut listed, pattern);
            continue;
        }
        for known in adapter.known.iter().filter(|k| allows(pattern, k)) {
            push_unique(&mut listed, known);
        }
    }
    listed
}

fn push_unique(listed: &mut Vec<String>, name: &str) {
    if !listed.iter().any(|m| m == name) {
        listed.push(name.to_owned());
    }
}

impl SubscriptionEntitlement {
    /// Revocation outranks expiry; a record expires at its `expires_at` second.
    pub fn status_at(&self, now: u64) -> AuthStatus {
        match self.status {
            AuthStatus::Revoked => AuthStatus::Revoked,
            AuthStatus::Expired => AuthStatus::Expired,
            AuthStatus::Unverified if self.expires_at.is_some_and(|t| t <= now) => {
                AuthStatus::Expired
            }
            AuthStatus::Unverified => AuthStatus::Unverified,
        }
    }

    /// Refuses a revoked or expired record, and a model outside the allowed set. The model name
    /// is also checked as a safe argument, so it can never read as a flag.
    pub fn authorize(&self, model: &str, now: u64) -> Result<(), AuthError> {
        match self.status_at(now) {
            AuthStatus::Revoked => return Err(AuthError::Revoked),
            AuthStatus::Expired => return Err(AuthError::Expired),
            AuthStatus::Unverified => {}
        }
        if valid_model_name(model) && self.models.iter().any(|p| allows(p, model)) {
            Ok(())
        } else {
            Err(AuthError::UnsupportedEntitlement)
        }
    }
}

fn config(message: String) -> AppError {
    AppError::Config(message)
}

/// Lowercased, without the Windows verbatim prefix, so spellings of one path compare equal.
fn plain(path: &Path) -> PathBuf {
    let real = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
    let text = real.to_string_lossy().to_lowercase();
    PathBuf::from(text.strip_prefix(r"\\?\").unwrap_or(&text))
}

#[cfg(windows)]
fn candidate_names(binary: &str) -> Vec<String> {
    vec![format!("{binary}.exe"), format!("{binary}.cmd")]
}

#[cfg(not(windows))]
fn candidate_names(binary: &str) -> Vec<String> {
    vec![binary.to_owned()]
}

/// The absolute path of the adapter's binary: found by walking the absolute entries of
/// `search_path`, a regular file, and not inside any `protected` directory (the workspace and
/// ATHENA_HOME), so a project cannot plant the program Athena runs. Never a shell.
pub fn resolve_binary(
    adapter: &CliAdapter,
    search_path: &OsStr,
    protected: &[PathBuf],
) -> Result<PathBuf, AppError> {
    let name = adapter.binary;
    for dir in std::env::split_paths(search_path).filter(|d| d.is_absolute()) {
        for file in candidate_names(name) {
            let candidate = dir.join(file);
            let Ok(meta) = fs::metadata(&candidate) else {
                continue;
            };
            if !meta.is_file() {
                return Err(config(format!(
                    "official CLI `{name}` resolves to something that is not a regular file"
                )));
            }
            let real = candidate.canonicalize().map_err(|_| not_found(name))?;
            let seen = plain(&real);
            if protected.iter().any(|p| seen.starts_with(plain(p))) {
                return Err(config(format!(
                    "official CLI `{name}` resolves inside the workspace or ATHENA_HOME; refused"
                )));
            }
            return Ok(real);
        }
    }
    Err(not_found(name))
}

fn not_found(name: &str) -> AppError {
    config(format!("official CLI `{name}` was not found on PATH"))
}

fn command(binary: &Path, args: &[&str]) -> Command {
    let mut command = Command::new(binary);
    command.args(args);
    crate::tools::process::scrub_env(&mut command);
    command
}

/// The message prefix of a CLI that exited non-zero; the redacted reason follows it.
const CLI_FAILED: &str = "the official CLI reported an error";
/// At most this many characters of a CLI's reason reach the user.
const REASON_CHARS: usize = 512;

/// Characters that show nothing yet would split a secret the scanner should see whole.
fn invisible(c: char) -> bool {
    (c.is_control() && !c.is_whitespace())
        || matches!(
            c,
            '\u{ad}' | '\u{34f}' | '\u{61c}' | '\u{180e}' | '\u{200b}'..='\u{200f}'
                | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{fe00}'..='\u{fe0f}'
                | '\u{feff}' | '\u{e0000}'..='\u{e007f}'
        )
}

/// Deletes whole CSI, OSC and other escape sequences, then the remaining invisible characters.
fn strip_invisible(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        let introducer = match c {
            '\u{1b}' => chars.next_if(|n| matches!(n, '[' | ']')),
            '\u{9b}' => Some('['),
            '\u{9d}' => Some(']'),
            _ => None,
        };
        match introducer {
            Some('[') => {
                while chars.next_if(|n| matches!(n, '!'..='?')).is_some() {}
                chars.next_if(|n| matches!(n, '@'..='~'));
            }
            // OSC ends at BEL or ST (`ESC \\`); an unterminated one ends with its line.
            Some(_) => {
                while let Some(n) = chars.next_if(|n| *n != '\n') {
                    if matches!(n, '\u{7}' | '\u{9c}')
                        || (n == '\u{1b}' && chars.next_if_eq(&'\\').is_some())
                    {
                        break;
                    }
                }
            }
            // `ESC ( B` and kin: intermediates, then one final byte.
            None if c == '\u{1b}' => {
                if chars.next_if(|n| matches!(n, '!'..='/')).is_some() {
                    while chars.next_if(|n| matches!(n, '!'..='/')).is_some() {}
                    chars.next_if(|n| matches!(n, '0'..='~'));
                }
            }
            None if invisible(c) => {}
            None => out.push(c),
        }
    }
    out
}

/// Where the token after the first `Bearer ` (any case) starts.
fn bearer_token_at(text: &str) -> Option<usize> {
    const WORD: &str = "bearer";
    text.to_ascii_lowercase()
        .match_indices(WORD)
        .find_map(|(at, _)| {
            let after = &text[at + WORD.len()..];
            let token = after.trim_start();
            (token.len() < after.len() && !token.is_empty()).then(|| text.len() - token.len())
        })
}

/// Redacts `text` and, after the first mask, withholds everything else: a key wrapped onto the
/// next line must not leak its tail.
fn redact_and_cut(text: &str) -> String {
    const MARK: &str = "[REDACTED ";
    let redacted = scanner::redact(text);
    let found = (redacted != text).then(|| redacted.find(MARK)).flatten();
    let Some(cut) = found.into_iter().chain(bearer_token_at(&redacted)).min() else {
        return redacted;
    };
    let (kept, rest) = redacted.split_at(cut);
    match rest.find(']') {
        Some(end) if rest.starts_with(MARK) => format!("{kept}{}", &rest[..=end]),
        _ => format!("{kept}[REDACTED]"),
    }
}

/// The reason a CLI gave on stderr, for the user: redacted, one line, bounded. A stream cut short
/// loses its last (possibly partial) line before redaction, so a secret split by the cut never
/// reaches the output as a fragment.
pub fn failure_detail(stderr: &str, truncated: bool) -> String {
    let complete = match (truncated, stderr.rfind('\n')) {
        (true, Some(cut)) => &stderr[..cut],
        (true, None) => "",
        (false, _) => stderr,
    };
    let redacted = redact_and_cut(&strip_invisible(complete));
    let flat: String = redacted
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let words = flat.split_whitespace().collect::<Vec<_>>().join(" ");
    let shown: String = words.chars().take(REASON_CHARS).collect();
    if shown.is_empty() {
        String::new()
    } else {
        format!(": {shown}")
    }
}

fn run(
    command: Command,
    input: String,
    timeout: Duration,
    cancel: &CancelFlag,
) -> Result<String, AppError> {
    match run_program(command, input, timeout, cancel) {
        Ok(done) if done.code == Some(0) => Ok(done.stdout),
        Ok(done) => Err(AppError::Runtime(format!(
            "{CLI_FAILED}{}",
            failure_detail(&done.stderr, done.stderr_truncated)
        ))),
        Err(Interrupted::Cancelled) => Err(AppError::Cancelled),
        Err(Interrupted::TimedOut) => Err(AppError::Runtime("the official CLI timed out".into())),
        Err(Interrupted::Overflow) => Err(AppError::Runtime(
            "the official CLI sent too much output".into(),
        )),
        Err(Interrupted::Failed) => Err(AppError::Runtime("cannot run the official CLI".into())),
    }
}

/// Runs the CLI's fixed status argument. Success means exit 0 only; its output is dropped, never
/// parsed or shown.
pub fn inspect_status(
    adapter: &CliAdapter,
    binary: &Path,
    timeout: Duration,
    cancel: &CancelFlag,
) -> Result<(), AppError> {
    let cmd = command(binary, adapter.status_args);
    run(cmd, String::new(), timeout, cancel)
        .map(|_| ())
        .map_err(|e| match e {
            AppError::Runtime(m) if m.starts_with(CLI_FAILED) => config(format!(
                "the official `{}` CLI reports no active login: sign in with that tool first{}",
                adapter.binary,
                &m[CLI_FAILED.len()..]
            )),
            other => other,
        })
}

/// Whether the CLI's sign-in file exists, looked up through `env` (the parent's variables). The
/// file is not opened: its content is a credential and is never read.
pub fn login_file_present(login: &LoginFile, env: &dyn Fn(&str) -> Option<String>) -> bool {
    login_file_path(login, env).is_some_and(|path| path.is_file())
}

/// Where the sign-in file is expected; an empty `home_var` counts as unset.
fn login_file_path(login: &LoginFile, env: &dyn Fn(&str) -> Option<String>) -> Option<PathBuf> {
    let base = env(login.home_var)
        .filter(|dir| !dir.is_empty())
        .or_else(|| env("USERPROFILE"))
        .or_else(|| env("HOME"))?;
    Some(PathBuf::from(base).join(login.dir).join(login.file))
}

/// Refuses an adapter whose sign-in file is missing, before any process starts.
pub fn ensure_login_file(
    adapter: &CliAdapter,
    env: &dyn Fn(&str) -> Option<String>,
) -> Result<(), AppError> {
    match &adapter.login_file {
        Some(login) if !login_file_present(login, env) => {
            let expected = login_file_path(login, env)
                .unwrap_or_else(|| Path::new("~").join(login.dir).join(login.file));
            Err(config(format!(
                "the official `{}` CLI reports no active login: sign in with that tool first \
                 (expected sign-in file {}; this location is unverified)",
                adapter.binary,
                expected.display()
            )))
        }
        _ => Ok(()),
    }
}

/// Everything one delegated turn needs except the cancel flag.
pub struct TurnRequest<'a> {
    pub entitlement: &'a SubscriptionEntitlement,
    pub adapter: &'a CliAdapter,
    pub binary: &'a Path,
    pub model: &'a str,
    pub prompt: &'a str,
    pub now: u64,
    pub timeout: Duration,
}

/// The only way to run a turn: the entitlement is checked first, so a refused request starts no
/// process. The prompt goes on stdin (never argv); the reply is redacted before it is returned.
pub fn authorized_turn(req: &TurnRequest, cancel: &CancelFlag) -> Result<String, AppError> {
    if !AuthCapabilities::CLI_SUBSCRIPTION.supports_cli_delegation {
        return Err(AuthError::UnsupportedOperation.into());
    }
    req.entitlement.authorize(req.model, req.now)?;
    let mut args = req.adapter.turn_args.to_vec();
    if let Some(flag) = req.adapter.model_flag {
        args.extend([flag, req.model]);
    }
    let reply = run(
        command(req.binary, &args),
        req.prompt.to_owned(),
        req.timeout,
        cancel,
    )?;
    match scanner::redact(reply.trim_end()) {
        text if text.is_empty() => Err(AppError::Runtime("the official CLI sent no reply".into())),
        text => Ok(text),
    }
}
