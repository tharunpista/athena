//! Session transcripts: one JSONL file per session, `<id>.jsonl`, inside the sessions dir.
//! Transcripts hold only the message objects the agent loop produced.

use std::fs;
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{json, Value};

use crate::cli::parse_session_id;
use crate::error::AppError;

const EXTENSION: &str = "jsonl";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionInfo {
    pub id: String,
    pub messages: usize,
    /// Seconds since the Unix epoch.
    pub modified: u64,
}

fn unix_secs(time: SystemTime) -> u64 {
    time.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// Validates the id first, so it can never name a path outside `dir`.
fn session_path(dir: &Path, id: &str) -> Result<PathBuf, AppError> {
    parse_session_id(id).map_err(AppError::Config)?;
    Ok(dir.join(format!("{id}.{EXTENSION}")))
}

fn not_found(id: &str) -> AppError {
    AppError::Config(format!("no session `{id}`"))
}

/// `<epoch seconds>-<pid>-<counter>`, skipping any id whose file already exists.
pub fn new_session_id(dir: &Path) -> String {
    static COUNTER: AtomicU32 = AtomicU32::new(0);
    let secs = unix_secs(SystemTime::now());
    loop {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let id = format!("{secs}-{}-{n}", std::process::id());
        if !dir.join(format!("{id}.{EXTENSION}")).exists() {
            return id;
        }
    }
}

pub fn load_session(dir: &Path, id: &str) -> Result<Vec<Value>, AppError> {
    let path = session_path(dir, id)?;
    let text = match fs::read_to_string(&path) {
        Ok(text) => text,
        Err(err) if err.kind() == ErrorKind::NotFound => return Err(not_found(id)),
        Err(err) => return Err(err.into()),
    };
    text.lines()
        .enumerate()
        .map(|(i, line)| {
            serde_json::from_str(line).map_err(|_| {
                AppError::Config(format!("session `{id}` is corrupt at line {}", i + 1))
            })
        })
        .collect()
}

/// Every `<valid id>.jsonl` in `dir` with its modified time; empty if `dir` is missing.
fn session_files(dir: &Path) -> Result<Vec<(String, SystemTime, PathBuf)>, AppError> {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(err.into()),
    };
    let mut files = Vec::new();
    for entry in entries {
        let path = entry?.path();
        let id = match (path.extension(), path.file_stem().and_then(|s| s.to_str())) {
            (Some(ext), Some(stem)) if ext == EXTENSION && parse_session_id(stem).is_ok() => stem,
            _ => continue,
        };
        let meta = fs::metadata(&path)?;
        if meta.is_file() {
            files.push((id.to_owned(), meta.modified()?, path));
        }
    }
    Ok(files)
}

pub fn latest_session_id(dir: &Path) -> Result<Option<String>, AppError> {
    let files = session_files(dir)?;
    Ok(files
        .into_iter()
        .max_by(|a, b| (a.1, &a.0).cmp(&(b.1, &b.0)))
        .map(|(id, _, _)| id))
}

/// Writes a temp file in `dir`, then renames it over the target, so a failed write leaves any
/// prior transcript intact.
pub fn save_session(dir: &Path, id: &str, messages: &[Value]) -> Result<(), AppError> {
    let path = session_path(dir, id)?;
    crate::vault::create_private_dir(dir)?;
    let temp = dir.join(format!(".{id}.tmp"));
    let write = || -> std::io::Result<()> {
        let mut file = fs::File::create(&temp)?;
        for message in messages {
            writeln!(file, "{message}")?;
        }
        file.sync_all()?;
        fs::rename(&temp, &path)
    };
    write().inspect_err(|_| {
        let _ = fs::remove_file(&temp);
    })?;
    Ok(())
}

pub fn list_sessions(dir: &Path) -> Result<Vec<SessionInfo>, AppError> {
    let mut list = Vec::new();
    for (id, modified, path) in session_files(dir)? {
        let text = fs::read_to_string(&path)?;
        list.push(SessionInfo {
            id,
            messages: text.lines().filter(|l| !l.trim().is_empty()).count(),
            modified: unix_secs(modified),
        });
    }
    list.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(list)
}

pub fn export_session(dir: &Path, id: &str) -> Result<Value, AppError> {
    Ok(json!({"id": id, "messages": load_session(dir, id)?}))
}

pub fn delete_session(dir: &Path, id: &str) -> Result<(), AppError> {
    match fs::remove_file(session_path(dir, id)?) {
        Err(err) if err.kind() == ErrorKind::NotFound => Err(not_found(id)),
        other => Ok(other?),
    }
}

#[cfg(test)]
mod tests;
