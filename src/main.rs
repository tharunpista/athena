//! The `athena` binary: parse, read terminal facts, dispatch, exit.
//! Startup does no filesystem, keyring, subprocess or network work. The only environment
//! reads are `NO_COLOR` and `TERM`, used for the colour decision.

mod agent;
mod auth;
mod broker;
mod cancel;
mod catalog;
mod cli;
mod cmd;
mod config;
mod context;
mod credentials;
mod display;
mod error;
mod prompt;
mod provider;
mod scanner;
mod sessions;
mod tools;
mod vault;

use std::io::{IsTerminal, Write};
use std::process::ExitCode;

use error::AppError;

fn main() -> ExitCode {
    let cli = cli::parse_args();
    let stdout_tty = std::io::stdout().is_terminal();
    let no_color = cli::no_color_requested(std::env::var_os("NO_COLOR").as_deref());
    let term_dumb = std::env::var("TERM").is_ok_and(|term| term == "dumb");
    let caps = cli::TerminalCaps {
        stdin_tty: std::io::stdin().is_terminal(),
        stdout_tty,
        stderr_tty: std::io::stderr().is_terminal(),
        color: cli::resolve_color(cli.color, stdout_tty, no_color, term_dumb),
    };
    match cmd::dispatch(cli, caps) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            if !matches!(err, AppError::BrokenPipe) {
                let _ = writeln!(std::io::stderr(), "athena: {err}");
            }
            err.exit_code()
        }
    }
}
