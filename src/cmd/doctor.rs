//! `athena doctor`: a read-only report. Reads the config file; creates nothing.

use std::io::Write;

use crate::cli::{Cli, TerminalCaps};
use crate::config::{process_env, Config};
use crate::error::AppError;
use crate::provider;

pub fn run(cli: &Cli, caps: TerminalCaps) -> Result<(), AppError> {
    let cwd = std::env::current_dir()?;
    let (path, status, config) = match Config::load_from_env(cli, None, &process_env, &cwd) {
        Ok(loaded) => loaded,
        Err(err) => {
            // Reasons never echo file contents; the same error also reaches stderr via main.
            writeln!(std::io::stdout(), "config_status: error: {err}")?;
            return Err(err);
        }
    };
    let path = path.display();
    let model = config.model.map_or_else(
        || "unset".to_owned(),
        |m| format!("{}/{}", m.provider, m.model),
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
    Ok(())
}
