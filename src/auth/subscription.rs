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
const ENV_PREFIX: &str = "ATHENA_";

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
    },
    CliAdapter {
        provider: "gemini",
        binary: "gemini",
        status_args: &["--version"],
        turn_args: &["-p", "Answer the request on stdin."],
        model_flag: Some("-m"),
        signin: None,
        models: &["gemini-*"],
        // Names from the Gemini CLI model docs and their mirrors (`gemini -m gemini-2.5-pro`);
        // confirm against the official model selection page before relying on the exact list.
        known: &[
            "gemini-2.5-pro",
            "gemini-2.5-flash",
            "gemini-2.5-flash-lite",
            "gemini-3-pro-preview",
        ],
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
    for (name, _) in std::env::vars_os() {
        if name
            .to_string_lossy()
            .to_ascii_uppercase()
            .starts_with(ENV_PREFIX)
        {
            command.env_remove(name);
        }
    }
    command
}

fn run(
    command: Command,
    input: String,
    timeout: Duration,
    cancel: &CancelFlag,
) -> Result<String, AppError> {
    match run_program(command, input, timeout, cancel) {
        Ok(done) if done.code == Some(0) => Ok(done.stdout),
        Ok(_) => Err(AppError::Runtime(
            "the official CLI reported an error".into(),
        )),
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
            AppError::Runtime(m) if m.ends_with("reported an error") => config(format!(
                "the official `{}` CLI reports no active login: sign in with that tool first",
                adapter.binary
            )),
            other => other,
        })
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
