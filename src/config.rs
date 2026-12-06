//! Configuration: defaults < config.toml < ATHENA_* env < command line.

mod secret;
pub use secret::SecretString;
#[cfg(test)]
mod tests;

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use clap::ValueEnum;
use serde::{Deserialize, Serialize};

use crate::cli::{parse_max_turns, parse_model, parse_positive, Cli, ModelRef, WorkMode};
use crate::error::AppError;

pub type Env<'a> = &'a dyn Fn(&str) -> Option<String>;

const DEFAULT_MAX_TURNS: u32 = 25;
const DEFAULT_TIMEOUT_SECS: u64 = 60;

pub fn process_env(key: &str) -> Option<String> {
    std::env::var(key).ok()
}

#[derive(Debug)]
pub struct AppPaths {
    // Read by the sessions step.
    pub athena_home: PathBuf,
    pub config_file: PathBuf,
    /// Computed only; never created here.
    // Read by the sessions step.
    pub sessions_dir: PathBuf,
}

impl AppPaths {
    /// `_cwd` is unused: nothing is placed relative to the project any more.
    pub fn from_lookup(env: Env, _cwd: &Path) -> Result<Self, AppError> {
        let get = |key| env(key).filter(|v| !v.is_empty());
        let athena_home = match get("ATHENA_HOME") {
            // Rebuilt from components so a `/`-written home gets native separators on Windows.
            Some(home) => Path::new(&home).components().collect(),
            None => {
                let base = get("USERPROFILE").or_else(|| get("HOME")).ok_or_else(|| {
                    AppError::Config("cannot locate a home directory: set ATHENA_HOME".into())
                })?;
                PathBuf::from(base).join(".athena")
            }
        };
        Ok(Self {
            config_file: athena_home.join("config.toml"),
            sessions_dir: athena_home.join("sessions"),
            athena_home,
        })
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileConfig {
    model: Option<String>,
    mode: Option<WorkMode>,
    max_turns: Option<u32>,
    timeout_secs: Option<u64>,
    #[serde(default)]
    providers: BTreeMap<String, ProviderEntry>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderEntry {
    pub base_url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_url: Option<String>,
}

/// Names the first invalid URL field of an entry, never its value.
fn invalid_entry_field(id: &str, entry: &ProviderEntry) -> Option<&'static str> {
    let optional_ok =
        |url: &Option<String>| url.as_deref().is_none_or(|u| parse_base_url(u).is_ok());
    if let Err(why) = parse_base_url(&entry.base_url) {
        Some(if why == CREDENTIALS_IN_URL {
            "providers.*.base_url (credentials in the URL are not allowed; put the key in `athena auth login`)"
        } else {
            "providers.*.base_url (must use https, or http only for a local provider on localhost)"
        })
    // A dashboard URL stays loadable so `doctor` can warn and /connect can repair it.
    } else if !crate::provider::is_dashboard_url(&entry.base_url)
        && crate::provider::check_base_url(id, &entry.base_url).is_err()
    {
        // Only these two reasons reach here: parse_base_url admits https or loopback http.
        Some(if entry.base_url.starts_with("http://") {
            "providers.*.base_url (must use https, or http only for a local provider on localhost)"
        } else {
            "providers.*.base_url (private or loopback addresses are not allowed for this provider)"
        })
    } else if !optional_ok(&entry.device_url) {
        Some("providers.*.device_url")
    } else if !optional_ok(&entry.token_url) {
        Some("providers.*.token_url")
    } else {
        None
    }
}

#[derive(Debug)]
pub struct Config {
    pub model: Option<ModelRef>,
    pub mode: WorkMode,
    pub max_turns: u32,
    pub timeout_secs: u64,
    pub providers: BTreeMap<String, ProviderEntry>,
}

const CREDENTIALS_IN_URL: &str =
    "credentials in the URL are not allowed; put the key in `athena auth login`";

const BASE_URL_RULE: &str =
    "base_url must be https, or http for localhost/127.0.0.1/[::1] only, without credentials";

/// `https://`, or `http://` for loopback hosts only; no credentials, whitespace or controls.
pub fn parse_base_url(url: &str) -> Result<String, String> {
    let reject = || Err(BASE_URL_RULE.to_owned());
    if url
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || c == '\\')
    {
        return reject();
    }
    let (secure, rest) = match (url.strip_prefix("https://"), url.strip_prefix("http://")) {
        (Some(rest), _) => (true, rest),
        (None, Some(rest)) => (false, rest),
        _ => return reject(),
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.contains('@') {
        return Err(CREDENTIALS_IN_URL.to_owned());
    }
    let valid_port = |p: &str| {
        !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) && p.parse::<u16>().is_ok()
    };
    let loopback = if authority.starts_with('[') {
        let Some((host, suffix)) = authority.strip_prefix('[').and_then(|s| s.split_once(']'))
        else {
            return reject();
        };
        let port_ok = suffix.is_empty() || suffix.strip_prefix(':').is_some_and(valid_port);
        if host.is_empty() || !port_ok {
            return reject();
        }
        host == "::1"
    } else {
        let (host, port_ok) = match authority.split_once(':') {
            Some((host, port)) => (host, valid_port(port)),
            None => (authority, true),
        };
        if host.is_empty() || host.contains(['[', ']']) || !port_ok {
            return reject();
        }
        host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1"
    };
    if secure || loopback {
        Ok(url.to_owned())
    } else {
        reject()
    }
}

fn parse_timeout(raw: &str) -> Result<u64, String> {
    parse_positive(raw)
}

fn parse_mode(raw: &str) -> Result<WorkMode, String> {
    WorkMode::from_str(raw, false)
}

/// Names the invalid field of a parsed file, never its value.
fn invalid_field(file: &FileConfig) -> Option<&'static str> {
    if file
        .model
        .as_deref()
        .is_some_and(|m| parse_model(m).is_err())
    {
        Some("model")
    } else if file.max_turns == Some(0) {
        Some("max_turns")
    } else if file.timeout_secs == Some(0) {
        Some("timeout_secs")
    } else {
        file.providers
            .iter()
            .find_map(|(id, entry)| invalid_entry_field(id, entry))
    }
}

fn config_io_error(path: &Path, what: &str, err: &io::Error) -> AppError {
    AppError::Config(format!(
        "cannot {what} config file {} ({:?})",
        path.display(),
        err.kind()
    ))
}

/// A missing file is an empty table; an unparsable one is an error that never quotes it.
fn load_table(path: &Path) -> Result<toml::Table, AppError> {
    let text = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(toml::Table::new()),
        Err(err) => return Err(config_io_error(path, "read", &err)),
    };
    toml::from_str(text.strip_prefix('\u{feff}').unwrap_or(&text)).map_err(|_| {
        AppError::Config(format!(
            "invalid config file {}: syntax error or wrong type",
            path.display()
        ))
    })
}

/// Writes next to the target, syncs, then renames over it, so readers never see a partial file.
fn write_table(path: &Path, table: &toml::Table) -> Result<(), AppError> {
    let fail = |err: io::Error| config_io_error(path, "write", &err);
    let text = toml::to_string(table)
        .map_err(|_| AppError::Config("cannot serialize the config".into()))?;
    let dir = path.parent().filter(|d| !d.as_os_str().is_empty());
    if let Some(dir) = dir {
        crate::vault::create_private_dir(dir).map_err(fail)?;
    }
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let tmp = path.with_file_name(format!(".{name}.{}.tmp", std::process::id()));
    let result = fs::File::create(&tmp)
        .and_then(|mut file| {
            io::Write::write_all(&mut file, text.as_bytes())?;
            file.sync_all()
        })
        .and_then(|()| fs::rename(&tmp, path));
    if let Err(err) = result {
        let _ = fs::remove_file(&tmp);
        return Err(fail(err));
    }
    Ok(())
}

/// Sets the top-level `model`, keeping every other key and table.
// Called by the login/model-picker step.
pub fn save_default_model(path: &Path, model: &ModelRef) -> Result<(), AppError> {
    let mut table = load_table(path)?;
    let value = format!("{}/{}", model.provider, model.model);
    table.insert("model".into(), toml::Value::String(value));
    write_table(path, &table)
}

/// Removes the top-level `model` when it names `provider`; anything else is left alone.
pub fn clear_default_model_of(path: &Path, provider: &str) -> Result<(), AppError> {
    let mut table = load_table(path)?;
    let named = table
        .get("model")
        .and_then(toml::Value::as_str)
        .is_some_and(|m| m.split('/').next() == Some(provider));
    if named {
        table.remove("model");
        write_table(path, &table)?;
    }
    Ok(())
}

/// Validates before any disk access, then sets `[providers.<id>]`, keeping everything else.
// Called by the login/model-picker step.
pub fn save_provider(path: &Path, id: &str, entry: &ProviderEntry) -> Result<(), AppError> {
    let id_ok = !id.is_empty()
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
    if !id_ok {
        return Err(AppError::Config(
            "provider id must be non-empty ASCII letters, digits, '-' or '_'".into(),
        ));
    }
    if let Some(field) = invalid_entry_field(id, entry) {
        return Err(AppError::Config(format!("invalid value for `{field}`")));
    }
    let value = toml::Value::try_from(entry)
        .map_err(|_| AppError::Config("cannot serialize the provider entry".into()))?;
    let mut table = load_table(path)?;
    let providers = table
        .entry("providers")
        .or_insert_with(|| toml::Value::Table(toml::Table::new()));
    let Some(providers) = providers.as_table_mut() else {
        return Err(AppError::Config(format!(
            "invalid config file {}: `providers` must be a table",
            path.display()
        )));
    };
    providers.insert(id.to_owned(), value);
    write_table(path, &table)
}

/// Removes `[providers.<id>]`, keeping everything else; a missing file or entry is a no-op.
pub fn remove_provider(path: &Path, id: &str) -> Result<(), AppError> {
    let mut table = load_table(path)?;
    let removed = table
        .get_mut("providers")
        .and_then(toml::Value::as_table_mut)
        .is_some_and(|providers| providers.remove(id).is_some());
    if removed {
        write_table(path, &table)?;
    }
    Ok(())
}

/// `Ok(None)` means the file does not exist. Messages carry the path and a fixed reason only,
/// because toml errors quote the source text.
pub fn parse_file(path: &Path, read: io::Result<String>) -> Result<Option<FileConfig>, AppError> {
    let bad =
        |why: String| AppError::Config(format!("invalid config file {}: {why}", path.display()));
    let text = match read {
        Ok(text) => text,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(bad(format!("cannot read it ({:?})", err.kind()))),
    };
    let file: FileConfig = toml::from_str(text.strip_prefix('\u{feff}').unwrap_or(&text))
        .map_err(|_| bad("unknown field, syntax error or wrong type".into()))?;
    match invalid_field(&file) {
        Some(field) => Err(bad(format!("invalid value for `{field}`"))),
        None => Ok(Some(file)),
    }
}

/// Unset or empty is `None`; a non-empty invalid value is an error (the value is not echoed).
fn env_value<T>(
    env: Env,
    key: &str,
    parse: fn(&str) -> Result<T, String>,
) -> Result<Option<T>, AppError> {
    match env(key).filter(|v| !v.is_empty()) {
        None => Ok(None),
        Some(raw) => parse(&raw)
            .map(Some)
            .map_err(|_| AppError::Config(format!("invalid value in environment variable {key}"))),
    }
}

impl Config {
    /// `max_turns_flag` is the `exec --max-turns` value; model and mode come from `cli`.
    pub fn resolve(
        cli: &Cli,
        max_turns_flag: Option<u32>,
        env: Env,
        file: FileConfig,
    ) -> Result<Self, AppError> {
        // Already validated by `parse_file`.
        let file_model = file.model.as_deref().and_then(|m| parse_model(m).ok());
        Ok(Self {
            model: cli
                .model
                .clone()
                .or(env_value(env, "ATHENA_MODEL", parse_model)?)
                .or(file_model),
            mode: cli
                .mode
                .or(env_value(env, "ATHENA_MODE", parse_mode)?)
                .or(file.mode)
                .unwrap_or(WorkMode::Manual),
            max_turns: max_turns_flag
                .or(env_value(env, "ATHENA_MAX_TURNS", parse_max_turns)?)
                .or(file.max_turns)
                .unwrap_or(DEFAULT_MAX_TURNS),
            timeout_secs: env_value(env, "ATHENA_TIMEOUT_SECS", parse_timeout)?
                .or(file.timeout_secs)
                .unwrap_or(DEFAULT_TIMEOUT_SECS),
            providers: file.providers,
        })
    }

    /// Returns the status label (`loaded` or `default (file not found)`) with the config.
    pub fn load_with(
        cli: &Cli,
        max_turns_flag: Option<u32>,
        env: Env,
        path: &Path,
        read: io::Result<String>,
    ) -> Result<(&'static str, Self), AppError> {
        let (status, file) = match parse_file(path, read)? {
            Some(file) => ("loaded", file),
            None => ("default (file not found)", FileConfig::default()),
        };
        Ok((status, Self::resolve(cli, max_turns_flag, env, file)?))
    }

    /// Shared by `exec` and `doctor`: locates, reads and validates the config in one path.
    pub fn load_from_env(
        cli: &Cli,
        max_turns_flag: Option<u32>,
        env: Env,
        cwd: &Path,
    ) -> Result<(PathBuf, &'static str, Self), AppError> {
        let paths = AppPaths::from_lookup(env, cwd)?;
        let read = fs::read_to_string(&paths.config_file);
        let (status, config) = Self::load_with(cli, max_turns_flag, env, &paths.config_file, read)?;
        Ok((paths.config_file, status, config))
    }

    /// Reads the real environment and file system.
    pub fn load(cli: &Cli, max_turns_flag: Option<u32>, cwd: &Path) -> Result<Self, AppError> {
        Self::load_from_env(cli, max_turns_flag, &process_env, cwd).map(|(_, _, config)| config)
    }
}
