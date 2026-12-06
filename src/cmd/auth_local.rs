//! `athena auth local`: connect, status and remove for local model servers. The endpoint is
//! probed before anything is stored. A token comes from an environment variable or piped stdin,
//! never from the command line, and is never printed.

use std::io::{BufRead, Write};

use zeroize::Zeroizing;

use super::auth::read_key;
use crate::auth::local::{
    default_endpoint, probe, LocalAuthMode, LocalEndpoint, LocalError, LocalRecord,
};
use crate::auth::{AccountId, AuthProviderId, AuthType, CredentialRef, UNKEYED_FINGERPRINT};
use crate::cancel::{self, CancelFlag};
use crate::catalog::scan;
use crate::cli::{LocalCommand, TerminalCaps};
use crate::config::{AppPaths, Env};
use crate::credentials::local as stored;
use crate::error::AppError;
use crate::provider::Agents;

const HTTP_TIMEOUT_SECS: u64 = 10;

/// What the commands need from outside: the HTTP agents, the cancel flag and whether stdin is a
/// terminal (a token is never read from one).
pub(super) struct Seams<'a> {
    pub agents: &'a Agents,
    pub cancel: &'a CancelFlag,
    pub stdin_tty: bool,
}

pub fn run(
    action: &LocalCommand,
    paths: &AppPaths,
    caps: TerminalCaps,
    input: (Env, impl BufRead),
    out: &mut impl Write,
) -> Result<(), AppError> {
    let (agents, cancel) = (Agents::new(HTTP_TIMEOUT_SECS), CancelFlag::new());
    cancel::install(&cancel);
    let seams = Seams {
        agents: &agents,
        cancel: &cancel,
        stdin_tty: caps.stdin_tty,
    };
    run_with(action, paths, &seams, input, out)
}

fn ids(provider: &str, account: &str) -> Result<(AuthProviderId, AccountId), AppError> {
    Ok((AuthProviderId::new(provider)?, AccountId::new(account)?))
}

pub(super) fn run_with(
    action: &LocalCommand,
    paths: &AppPaths,
    seams: &Seams,
    input: (Env, impl BufRead),
    out: &mut impl Write,
) -> Result<(), AppError> {
    match action {
        LocalCommand::Connect { .. } => connect(action, paths, seams, input, out),
        LocalCommand::Status => status(paths, out),
        LocalCommand::Remove { provider, account } => {
            let (p, a) = ids(provider, account)?;
            let record = stored::list(paths)?
                .into_iter()
                .find_map(|(sp, sa, record)| (sp == p && sa == a).then_some(record))
                .ok_or(crate::auth::AuthError::AccountNotFound)?;
            // Purge first, as for an OAuth remove: a failed purge leaves the record for a retry.
            scan::purge_local(&paths.athena_home, &p, &record.base_url)
                .map_err(|_| AppError::Runtime("could not update the model cache".into()))?;
            stored::remove(paths, &p, &a)?;
            writeln!(out, "{p}/{a} removed")?;
            Ok(())
        }
    }
}

fn connect(
    action: &LocalCommand,
    paths: &AppPaths,
    seams: &Seams,
    (env, stdin): (Env, impl BufRead),
    out: &mut impl Write,
) -> Result<(), AppError> {
    let LocalCommand::Connect {
        provider,
        account,
        endpoint,
        token_from_env,
        token_stdin,
        allow_lan,
    } = action
    else {
        return Ok(());
    };
    let (p, a) = ids(provider, account)?;
    let base_url = endpoint
        .clone()
        .or_else(|| default_endpoint(p.as_str()).map(str::to_owned))
        .ok_or(LocalError::EndpointRequired)?;
    let token = if token_from_env.is_some() || *token_stdin {
        let key = read_key(token_from_env.as_deref(), env, seams.stdin_tty, stdin)?;
        Some(Zeroizing::new(key.expose().to_owned()))
    } else {
        None
    };
    let record = LocalRecord {
        base_url,
        auth_mode: if token.is_some() {
            LocalAuthMode::BearerToken
        } else {
            LocalAuthMode::None
        },
        allow_non_loopback: *allow_lan,
    };
    let found = LocalEndpoint::new(p.clone(), a.clone(), record, token)?;
    let models = probe(seams.agents, &found, seams.cancel)?;
    stored::save(paths, &found)?;
    let cred = CredentialRef::new(p, a, AuthType::LocalEndpoint, UNKEYED_FINGERPRINT);
    writeln!(out, "connected {cred} models={}", models.len())?;
    Ok(())
}

fn status(paths: &AppPaths, out: &mut impl Write) -> Result<(), AppError> {
    for (provider, account, record) in stored::list(paths)? {
        writeln!(
            out,
            "{provider}/{account} auth={} url={} allow_non_loopback={}",
            record.auth_mode.as_str(),
            record.base_url,
            record.allow_non_loopback
        )?;
    }
    Ok(())
}
