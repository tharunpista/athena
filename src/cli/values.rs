//! Pure value types for the command line. No I/O, no globals, no std imports.

use clap::ValueEnum;

/// Tool-call approval policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WorkMode {
    Manual,
    Auto,
    Plan,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ColorChoice {
    Auto,
    Always,
    Never,
}

/// A `provider/model` pair. Only the syntax is checked here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModelRef {
    pub provider: String,
    pub model: String,
}

/// Both sides of the first `/` must be non-empty with no whitespace or control characters.
/// Never looks at disk, env or providers.
pub fn parse_model(raw: &str) -> Result<ModelRef, String> {
    let clean = |s: &str| !s.is_empty() && !s.chars().any(|c| c.is_whitespace() || c.is_control());
    match raw.split_once('/') {
        Some((provider, model)) if clean(provider) && clean(model) => Ok(ModelRef {
            provider: provider.to_owned(),
            model: model.to_owned(),
        }),
        _ => Err(format!("expected provider/model, got `{raw}`")),
    }
}

/// A whole number of at least 1.
pub fn parse_positive<T>(raw: &str) -> Result<T, String>
where
    T: std::str::FromStr + PartialOrd + From<u8>,
{
    match raw.parse::<T>() {
        Ok(n) if n >= T::from(1) => Ok(n),
        _ => Err(format!(
            "expected a whole number of at least 1, got `{raw}`"
        )),
    }
}

pub fn parse_max_turns(raw: &str) -> Result<u32, String> {
    parse_positive(raw)
}

/// Syntax only: non-empty, ASCII alphanumeric, `-` or `_`. Rules out paths and `..`.
pub fn parse_session_id(raw: &str) -> Result<String, String> {
    let valid = |c: char| c.is_ascii_alphanumeric() || c == '-' || c == '_';
    if !raw.is_empty() && raw.chars().all(valid) {
        Ok(raw.to_owned())
    } else {
        Err(format!(
            "invalid session id `{raw}`: use letters, digits, `-` and `_` only"
        ))
    }
}

/// no-color.org: `NO_COLOR` counts only when set to a non-empty value.
pub fn no_color_requested(raw: Option<&std::ffi::OsStr>) -> bool {
    raw.is_some_and(|value| !value.is_empty())
}

/// Facts about the process, gathered once by `main.rs` before dispatch.
#[derive(Debug, Clone, Copy)]
pub struct TerminalCaps {
    pub stdin_tty: bool,
    pub stdout_tty: bool,
    /// Approval questions are printed here, so a redirected stderr cannot approve anything.
    pub stderr_tty: bool,
    pub color: bool,
}

/// `always` and `never` win. `auto` needs a terminal stdout, no `NO_COLOR`, and a non-dumb `TERM`.
pub fn resolve_color(
    choice: ColorChoice,
    stdout_tty: bool,
    no_color: bool,
    term_dumb: bool,
) -> bool {
    match choice {
        ColorChoice::Always => true,
        ColorChoice::Never => false,
        ColorChoice::Auto => stdout_tty && !no_color && !term_dumb,
    }
}
