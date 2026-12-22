//! `athena sessions list|export|delete`.

use std::io::Write;

use crate::cli::SessionCommand;
use crate::config::{process_env, AppPaths};
use crate::display::escape_json;
use crate::error::AppError;
use crate::sessions;

pub fn run(action: &SessionCommand) -> Result<(), AppError> {
    let cwd = std::env::current_dir()?;
    let dir = AppPaths::from_lookup(&process_env, &cwd)?.sessions_dir;
    let mut out = std::io::stdout().lock();
    match action {
        SessionCommand::List => {
            let list = sessions::list_sessions(&dir)?;
            if list.is_empty() {
                writeln!(out, "no saved sessions")?;
            }
            for s in list {
                writeln!(
                    out,
                    "{}  messages={}  modified={}",
                    s.id, s.messages, s.modified
                )?;
            }
        }
        SessionCommand::Export { id } => {
            let value = sessions::export_session(&dir, id)?;
            let text = serde_json::to_string_pretty(&value)
                .map_err(|e| AppError::Runtime(format!("cannot render session: {e}")))?;
            writeln!(out, "{}", escape_json(&text))?;
        }
        SessionCommand::Delete { id } => {
            sessions::delete_session(&dir, id)?;
            writeln!(out, "deleted session {id}")?;
        }
    }
    out.flush()?;
    Ok(())
}
