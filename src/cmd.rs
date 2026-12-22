//! Command dispatch.

mod auth;
mod auth_local;
mod auth_oauth;
mod auth_policy;
mod auth_subscription;
mod doctor;
mod exec;
mod interactive;
mod models;
mod scan_staged;
mod sessions;
#[cfg(test)]
mod tests_auth_local;
#[cfg(test)]
mod tests_auth_policy;
#[cfg(test)]
mod tests_auth_subscription;
#[cfg(test)]
mod tests_subscription_loops;

use crate::cli::{Cli, Command, TerminalCaps};
use crate::error::AppError;

/// Why the interactive loop may not start on these streams.
fn interactive_refusal(caps: TerminalCaps) -> Option<&'static str> {
    if !(caps.stdin_tty && caps.stdout_tty) {
        return Some("interactive mode needs a terminal on stdin and stdout; for headless use run `athena exec \"...\"`");
    }
    if !caps.stderr_tty {
        return Some("interactive mode needs a terminal on stderr: approval questions are printed there, and redirecting it would hide them");
    }
    None
}

pub fn dispatch(cli: Cli, caps: TerminalCaps) -> Result<(), AppError> {
    match &cli.command {
        None => match interactive_refusal(caps) {
            Some(why) => Err(AppError::Usage(why.into())),
            None => interactive::run(&cli),
        },
        Some(Command::Exec {
            prompt,
            json,
            max_turns,
        }) => exec::run(&cli, prompt.as_deref(), *json, *max_turns, caps),
        Some(Command::Auth { action }) => auth::run(&cli, action, caps),
        Some(Command::Models { provider, refresh }) => {
            models::run(&cli, provider.as_deref(), *refresh)
        }
        Some(Command::Sessions { action }) => sessions::run(action),
        Some(Command::Doctor) => doctor::run(&cli, caps),
        Some(Command::ScanStaged) => scan_staged::run(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interactive_mode_needs_all_three_streams_on_a_terminal() {
        let tty = TerminalCaps {
            stdin_tty: true,
            stdout_tty: true,
            stderr_tty: true,
            color: false,
        };
        assert_eq!(interactive_refusal(tty), None);
        let why = interactive_refusal(TerminalCaps {
            stderr_tty: false,
            ..tty
        })
        .expect("a redirected stderr hides approval questions");
        assert!(why.contains("stderr") && why.contains("approval"), "{why}");
        for caps in [
            TerminalCaps {
                stdin_tty: false,
                ..tty
            },
            TerminalCaps {
                stdout_tty: false,
                ..tty
            },
        ] {
            assert!(interactive_refusal(caps).is_some());
        }
    }
}
