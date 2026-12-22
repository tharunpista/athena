//! `athena doctor`: a read-only report. Reads the config file; creates nothing.

use std::io::Write;

use crate::cli::{Cli, TerminalCaps};
use crate::config::{process_env, AppPaths, Config, Env};
use crate::credentials;
use crate::display::escape_json;
use crate::error::AppError;
use crate::provider;

pub fn run(cli: &Cli, caps: TerminalCaps) -> Result<(), AppError> {
    let cwd = std::env::current_dir()?;
    let (path, status, config) = match Config::load_from_env(cli, None, &process_env, &cwd) {
        Ok(loaded) => loaded,
        Err(err) => {
            // Reasons never echo file contents; the same error also reaches stderr via main.
            writeln!(
                std::io::stdout(),
                "config_status: error: {err}\n\
                 next: correct the file or variable named above, then run `athena doctor` again"
            )?;
            return Err(err);
        }
    };
    let path = path.display();
    let model = config.model.as_ref().map_or_else(
        || "unset".to_owned(),
        // A name saved before listings were filtered may still hold hidden characters.
        |m| escape_json(&format!("{}/{}", m.provider, m.model)),
    );
    let mode = format!("{:?}", config.mode).to_lowercase();
    let names: Vec<&str> = config.providers.keys().map(String::as_str).collect();
    writeln!(
        std::io::stdout(),
        "version: {}\nconfig_file: {path}\nconfig_status: {status}\nmodel: {model}\nmode: {mode}\n\
         max_turns: {}\ntimeout_secs: {}\nproviders: {} [{}]\nstdin_tty: {}\nstdout_tty: {}\ncolor: {}",
        env!("CARGO_PKG_VERSION"),
        config.max_turns,
        config.timeout_secs,
        names.len(),
        names.join(", "),
        caps.stdin_tty,
        caps.stdout_tty,
        caps.color,
    )?;
    for (id, entry) in &config.providers {
        if provider::base_url_looks_like_web_page(&entry.base_url) {
            writeln!(
                std::io::stdout(),
                "warning: providers.{id}.base_url looks like a web page; run /connect to fix it"
            )?;
        }
    }
    let store = credentials::store_exists(&AppPaths::from_lookup(&process_env, &cwd)?);
    if let Some(missing) = missing_access(&config, &process_env) {
        let step = match store {
            Ok(false) => missing,
            Ok(true) => unopened_store(&config),
            Err(err) => format!("the stored credentials cannot be used: {err}"),
        };
        writeln!(std::io::stdout(), "next: {step}")?;
    }
    if config.model.is_none() {
        writeln!(
            std::io::stdout(),
            "next: no model is set: run `athena` and type /models, or add \
             `model = \"provider/model\"` to {path}"
        )?;
    }
    Ok(())
}

/// Why the config and environment alone cannot reach a model, and how to fix it. `None` when they
/// can. A stored credential may still fill the gap; this never looks at one.
fn missing_access(config: &Config, env: Env) -> Option<String> {
    let Some(model) = &config.model else {
        let ready = provider::all_providers(&config.providers)
            .iter()
            .any(|id| credentials::env_var_for(id, env).is_some())
            || config
                .providers
                .values()
                .any(|entry| entry.base_url.starts_with("http://"));
        return (!ready).then(|| {
            "no provider key found: run `athena` and type /connect, or put a key in a variable and \
             run `athena auth login <provider> --from-env <VARIABLE>` (ollama and lmstudio need no key)"
                .to_owned()
        });
    };
    let id = &model.provider;
    match provider::resolve_base_url(id, &config.providers) {
        Err(err) => Some(err.to_string()),
        // Config allows plain http for local servers only, and those need no key.
        Ok(url) if url.starts_with("http://") => None,
        Ok(_) => {
            let found = credentials::env_var_for(id, env).is_some()
                || env(credentials::GENERIC_KEY_VAR).is_some_and(|v| !v.is_empty());
            (!found).then(|| {
                format!(
                    "no key found for provider `{id}`: run `athena` and type /connect, or set {}",
                    credentials::env_var_name(id)
                )
            })
        }
    }
}

/// Opening the store can ask for the keyring and rewrites an old plaintext file, so it is not done.
fn unopened_store(config: &Config) -> String {
    let check = match &config.model {
        Some(m) => format!(
            "`athena models {}` to check this model's provider",
            m.provider
        ),
        None => "`athena auth status` to see which providers have one".to_owned(),
    };
    format!("doctor does not open your stored credentials: run {check}")
}
