//! `athena auth policy`: show, set and reset which credential types may serve a provider. Policy
//! lives in the encrypted vault; `*` names the global default. Nothing here prints a credential.

use std::io::Write;

use crate::auth::policy::{default_mode, AuthMode};
use crate::auth::AuthProviderId;
use crate::cli::PolicyCommand;
use crate::config::AppPaths;
use crate::credentials::{self, policy as stored};
use crate::error::AppError;

/// The vault entry name: `*` or a canonical provider id.
fn entry_name(provider: &str) -> Result<String, AppError> {
    if provider == stored::GLOBAL {
        return Ok(provider.to_owned());
    }
    Ok(AuthProviderId::new(provider)?.as_str().to_owned())
}

pub fn run(action: &PolicyCommand, paths: &AppPaths, out: &mut impl Write) -> Result<(), AppError> {
    match action {
        PolicyCommand::Show { provider: None } => {
            let entries = stored::list(paths)?;
            if entries.is_empty() {
                writeln!(out, "no policy stored: every provider uses its default")?;
            }
            for (name, mode) in entries {
                writeln!(out, "{}", line(&name, mode))?;
            }
        }
        PolicyCommand::Show {
            provider: Some(provider),
        } => show_one(&entry_name(provider)?, paths, out)?,
        PolicyCommand::Set {
            provider,
            policy_mode,
            allow,
        } => {
            let name = entry_name(provider)?;
            let mode = AuthMode::parse(policy_mode, allow.as_deref())?;
            mode.validate_for(&name)?;
            stored::set(paths, &name, &mode)?;
            writeln!(out, "policy for {name}: {}", mode.describe())?;
        }
        PolicyCommand::Reset { provider } => {
            let name = entry_name(provider)?;
            let had = stored::reset(paths, &name)?;
            let note = if had { "reset" } else { "already the default" };
            writeln!(out, "policy for {name}: {note}")?;
        }
    }
    Ok(())
}

fn line(name: &str, mode: Result<AuthMode, crate::auth::AuthError>) -> String {
    match mode {
        Ok(mode) => format!("{name}: {}", mode.describe()),
        Err(_) => format!("{name}: unreadable (run `athena auth policy reset {name}`)"),
    }
}

fn show_one(name: &str, paths: &AppPaths, out: &mut impl Write) -> Result<(), AppError> {
    if let Some(mode) = stored::get(paths, name)? {
        writeln!(out, "{}", line(name, mode))?;
        return Ok(());
    }
    // Nothing stored: the global default, else the built-in default for this provider.
    let fallback = match stored::get(paths, stored::GLOBAL)? {
        Some(Ok(mode)) => mode,
        Some(Err(_)) => {
            writeln!(
                out,
                "{}",
                line(stored::GLOBAL, Err(crate::auth::AuthError::CorruptMetadata))
            )?;
            return Ok(());
        }
        None => match AuthProviderId::new(name) {
            Ok(id) => {
                let endpoint = credentials::local::selected(paths, &id)?.is_some();
                default_mode(&id, endpoint)
            }
            Err(_) => AuthMode::AnyConfigured,
        },
    };
    writeln!(out, "{name}: {} (default)", fallback.describe())?;
    Ok(())
}
