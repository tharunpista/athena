//! `/connect`: pick a provider, enter a credential, verify it live, then save it. Saving lives in
//! `verify`.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, IsTerminal, Write};

use zeroize::Zeroizing;

use super::{verify, ActiveModel};
use crate::auth::policy::{self, Request, Resolved, Route};
use crate::auth::subscription::{canonical_provider, listed_models, CliAdapter, ADAPTERS};
use crate::auth::{AuthProviderId, AuthType};
use crate::broker::{route_name, CredentialBroker};
use crate::cancel::CancelFlag;
use crate::cli::parse_session_id;
use crate::cmd::auth_subscription::{self, Seams};
use crate::config::{self, AppPaths, Env, ProviderEntry, SecretString};
use crate::credentials;
use crate::error::AppError;
use crate::provider;

const CUSTOM: &str = "custom";
const SUBSCRIPTION: &str = "subscription";
const OFFER: &str = "subscription (no API key needed)";

/// Everything `/connect` needs; the in-memory state it updates lives here.
pub(in crate::cmd) struct Connect<'a> {
    pub providers: BTreeMap<String, ProviderEntry>,
    pub paths: &'a AppPaths,
    pub http: &'a provider::Agents,
    pub env: Env<'a>,
    /// Keys saved during this session, so a connection is live without re-reading the file.
    pub session_keys: BTreeMap<String, SecretString>,
    /// Where `/connect` looks for the vendors' own CLIs; `None` offers no subscription.
    pub subscription: Option<&'a Seams<'a>>,
}

/// What one `/connect` changed: a provider whose credential was deleted, and the canonical id of a
/// subscription CLI that was just recorded.
#[derive(Default)]
pub(in crate::cmd) struct Outcome {
    pub deleted: Option<String>,
    pub connected: Option<String>,
}

pub(super) enum Acquired {
    Cancelled,
    Key(SecretString),
    /// A finished device grant: stored as an OAuth session (refresh token and expiry included),
    /// never as an API key.
    Device {
        tokens: provider::DeviceTokens,
        token_url: String,
        client_id: Option<String>,
    },
    /// Loopback endpoint with no credential.
    Open,
}

const MAX_KEY_BYTES: usize = 512;

type Io<'a> = (&'a mut dyn BufRead, &'a mut dyn Write, &'a mut dyn Write);

pub(super) fn ask(
    input: &mut dyn BufRead,
    err: &mut dyn Write,
    prompt: &str,
) -> Result<String, AppError> {
    write!(err, "{prompt}")?;
    err.flush()?;
    let mut line = String::new();
    input.read_line(&mut line)?;
    Ok(line.trim().to_owned())
}

/// The env var that supplies `name`'s key, if one is set. Only the provider's own variables count.
pub(super) fn env_source(c: &Connect, name: &str) -> Option<String> {
    credentials::env_var_for(name, c.env)
}

fn status(c: &Connect, stored: &BTreeSet<String>, name: &str) -> String {
    if c.session_keys.contains_key(name) {
        return "connected: stored".into();
    }
    match env_source(c, name) {
        Some(var) => format!("connected: env ({var})"),
        None if stored.contains(name) => "connected: stored".into(),
        None => "not connected".into(),
    }
}

fn menu(
    c: &Connect,
    stored: &BTreeSet<String>,
    (names, offer_subscription): (&[String], bool),
    out: &mut dyn Write,
) -> Result<(), AppError> {
    for (i, name) in names.iter().enumerate() {
        writeln!(out, "[{}] {name} ({})", i + 1, status(c, stored, name))?;
    }
    writeln!(out, "[{}] {CUSTOM}", names.len() + 1)?;
    if offer_subscription {
        writeln!(out, "[{}] {OFFER}", names.len() + 2)?;
    }
    Ok(())
}

fn select(names: &[String], answer: &str, offer_subscription: bool) -> Option<String> {
    let extra = [(CUSTOM, 1), (SUBSCRIPTION, 2)];
    let extra = &extra[..if offer_subscription { 2 } else { 1 }];
    if let Ok(n) = answer.parse::<usize>() {
        let found = extra.iter().find(|(_, i)| n == names.len() + i);
        return match found {
            Some((word, _)) => Some((*word).into()),
            None => names.get(n.checked_sub(1)?).cloned(),
        };
    }
    let is_extra = extra.iter().any(|(word, _)| *word == answer);
    (is_extra || names.iter().any(|n| n == answer)).then(|| answer.to_owned())
}

/// A provider chosen at the menu, and the config entry that must be written once it verifies.
type Chosen = (String, Option<ProviderEntry>);

/// Asks for an id and base URL and validates both. Nothing is saved until the check passes.
fn custom(input: &mut dyn BufRead, err: &mut dyn Write) -> Result<Option<Chosen>, AppError> {
    let id = ask(input, err, "provider id: ")?;
    // Syntax first, then the canonical (lowercase) spelling, so `MyLocal` and `mylocal` are one.
    let Some(id) = parse_session_id(&id)
        .ok()
        .and_then(|id| AuthProviderId::new(&id).ok())
        .map(|id| id.as_str().to_owned())
    else {
        writeln!(err, "invalid provider id: use letters, digits, '-' and '_'")?;
        return Ok(None);
    };
    let url = ask(input, err, "base_url: ")?;
    let Ok(base_url) = config::parse_base_url(&url) else {
        writeln!(
            err,
            "invalid base_url: use https, or http for loopback only"
        )?;
        return Ok(None);
    };
    if let Err(e) = provider::check_base_url(&id, &base_url) {
        writeln!(err, "athena: {e}")?;
        return Ok(None);
    }
    let Some(device_url) = optional_url(input, err, "device_url", "device_url (blank to skip): ")?
    else {
        return Ok(None);
    };
    let Some(token_url) = optional_url(input, err, "token_url", "token_url (blank to skip): ")?
    else {
        return Ok(None);
    };
    let entry = ProviderEntry {
        base_url,
        device_url,
        token_url,
    };
    Ok(Some((id, Some(entry))))
}

/// Cloudflare's endpoint holds the account id: ask for it, never splice raw text into the URL.
fn account_entry(
    input: &mut dyn BufRead,
    err: &mut dyn Write,
    id: &str,
) -> Result<Option<ProviderEntry>, AppError> {
    let account = ask(input, err, "account id (32 letters and digits): ")?;
    let Some(base_url) = provider::account_base_url(id, &account) else {
        writeln!(err, "invalid account id: expected 32 letters and digits")?;
        return Ok(None);
    };
    Ok(Some(ProviderEntry {
        base_url,
        device_url: None,
        token_url: None,
    }))
}

/// Outer `None`: invalid (message printed). Inner `None`: blank, skipped.
fn optional_url(
    input: &mut dyn BufRead,
    err: &mut dyn Write,
    field: &str,
    prompt: &str,
) -> Result<Option<Option<String>>, AppError> {
    let answer = ask(input, err, prompt)?;
    if answer.is_empty() {
        return Ok(Some(None));
    }
    match config::parse_base_url(&answer) {
        Ok(url) => Ok(Some(Some(url))),
        Err(_) => {
            writeln!(err, "invalid {field}: use https, or http for loopback only")?;
            Ok(None)
        }
    }
}

/// The route and key for `provider` right now, after the auth policy has allowed it: the one
/// decision every path shares, then the chosen method's secret and nothing else.
pub(in crate::cmd) fn resolve(
    c: &Connect,
    provider: &str,
    model: Option<&str>,
) -> Result<Resolved, AppError> {
    let id = AuthProviderId::new(provider)?;
    let request = Request {
        provider: &id,
        model,
        requested: None,
        generic_key: false,
        session_key: c.session_keys.get(provider),
    };
    policy::resolve(c.paths, c.env, c.http, &request)
}

/// `ATHENA_<PROVIDER>_CLIENT_ID`: the OAuth client id a device login presents and records.
fn client_id_for(c: &Connect, id: &str) -> Option<String> {
    let key_var = credentials::env_var_name(id);
    let var = format!("ATHENA_{}_CLIENT_ID", key_var.trim_end_matches("_API_KEY"));
    (c.env)(&var)
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
}

enum Next {
    /// Continue into the (re)connection flow.
    Go,
    Stop,
    Deleted,
}

/// The fingerprint of the key the auth policy would use for `id`, when that key is an API key. A key
/// the policy forbids is never read out, so it is never fingerprinted either.
pub(super) fn policy_fingerprint(c: &Connect, id: &str) -> Option<String> {
    let resolved = resolve(c, id, None).ok()?;
    if resolved.route != Route::Credential(AuthType::ApiKey) {
        return None;
    }
    let key = resolved.key?;
    Some(verify::display_fingerprint(c.paths, key.expose()))
}

/// For an already-connected provider: its non-reversible fingerprint and the manage menu.
fn existing(
    c: &mut Connect,
    id: &str,
    stored: &BTreeSet<String>,
    (input, out, err): Io,
) -> Result<Next, AppError> {
    if !c.session_keys.contains_key(id) && !stored.contains(id) {
        if env_source(c, id).is_some() {
            writeln!(
                err,
                "{id} uses an environment variable credential; it cannot be deleted here"
            )?;
        }
        return Ok(Next::Go);
    }
    if let Some(fingerprint) = policy_fingerprint(c, id) {
        writeln!(out, "{id} credential {fingerprint}")?;
    }
    let prompt =
        "[1] Replace credential  [2] Delete credential  [3] Rotate vault key  [4] Cancel: ";
    match ask(input, err, prompt)?.as_str() {
        "1" => Ok(Next::Go),
        "2" => verify::delete_credential(c, id, out).map(|()| Next::Deleted),
        "3" => rotate(c, out, err).map(|()| Next::Stop),
        _ => Ok(Next::Stop),
    }
}

fn rotate(c: &Connect, out: &mut dyn Write, err: &mut dyn Write) -> Result<(), AppError> {
    match credentials::rotate_vault_key(c.paths) {
        Ok(true) => writeln!(out, "rotated the vault key")?,
        Ok(false) => writeln!(err, "no credential vault to rotate")?,
        Err(e) => writeln!(err, "athena: {e}")?,
    }
    Ok(())
}

fn device_urls(c: &Connect, id: &str) -> Option<(String, String)> {
    let entry = c.providers.get(id)?;
    Some((entry.device_url.clone()?, entry.token_url.clone()?))
}

/// Why a typed key cannot be real; the key itself is never echoed. Blank is handled by the caller.
fn key_problem(key: &str) -> Option<&'static str> {
    if key.chars().any(char::is_whitespace) {
        Some("contains spaces")
    } else if key.chars().any(char::is_control) {
        Some("contains control characters")
    } else if key.len() > MAX_KEY_BYTES {
        Some("is longer than 512 bytes")
    } else {
        None
    }
}

/// Reads the key without echo when `tty`, else one line from `input`. The raw text is wiped when it drops, error paths included.
fn read_key(
    input: &mut dyn BufRead,
    err: &mut dyn Write,
    tty: bool,
    no_echo: impl FnOnce() -> std::io::Result<String>,
) -> Result<SecretString, AppError> {
    write!(err, "API key: ")?;
    err.flush()?;
    let mut raw = Zeroizing::new(String::new());
    if tty {
        raw = Zeroizing::new(no_echo()?);
        writeln!(err)?;
    } else {
        input.read_line(&mut raw)?;
    }
    Ok(SecretString::new(raw.trim().to_owned()))
}

fn api_key(
    base_url: &str,
    input: &mut dyn BufRead,
    err: &mut dyn Write,
) -> Result<Acquired, AppError> {
    // Unit tests never prompt the real terminal.
    let tty = !cfg!(test) && std::io::stdin().is_terminal();
    let secret = read_key(input, err, tty, rpassword::read_password)?;
    if let Some(problem) = key_problem(secret.expose()) {
        writeln!(err, "API key {problem}; paste the key only")?;
        return Ok(Acquired::Cancelled);
    }
    if !secret.expose().is_empty() {
        return Ok(Acquired::Key(secret));
    }
    if base_url.starts_with("https://") {
        writeln!(err, "an API key is required for this provider")?;
        return Ok(Acquired::Cancelled);
    }
    Ok(Acquired::Open)
}

fn device(
    c: &Connect,
    id: &str,
    urls: (String, String),
    cancel: &CancelFlag,
    err: &mut dyn Write,
) -> Result<Acquired, AppError> {
    let mut sleep = |d| std::thread::sleep(d);
    let client_id = client_id_for(c, id);
    match provider::device_grant(
        c.http.for_provider(id),
        id,
        (&urls.0, &urls.1),
        client_id.as_deref(),
        cancel,
        (&mut *err, &mut sleep),
    ) {
        Ok(tokens) => Ok(Acquired::Device {
            tokens,
            token_url: urls.1,
            client_id,
        }),
        Err(AppError::Cancelled) => Ok(Acquired::Cancelled),
        Err(_) => {
            writeln!(err, "device login failed")?;
            Ok(Acquired::Cancelled)
        }
    }
}

fn acquire(
    c: &Connect,
    id: &str,
    base_url: &str,
    (input, _, err): Io,
    cancel: &CancelFlag,
) -> Result<Acquired, AppError> {
    let Some(urls) = device_urls(c, id) else {
        return api_key(base_url, input, err);
    };
    match ask(input, err, "[1] API key  [2] browser device login: ")?.as_str() {
        "1" => api_key(base_url, input, err),
        "2" => device(c, id, urls, cancel, err),
        _ => Ok(Acquired::Cancelled),
    }
}

/// What the menu led to.
enum Pick<'a> {
    Provider(Chosen),
    /// A subscription, with the official CLIs found on this machine.
    Subscription(Vec<&'a CliAdapter>),
}

/// Menu choice to provider (and pending config entry). `None` means back to the prompt.
fn choose<'a>(
    c: &Connect<'a>,
    stored: &BTreeSet<String>,
    (input, out, err): Io,
) -> Result<Option<Pick<'a>>, AppError> {
    let names = provider::all_providers(&c.providers);
    let clis = c
        .subscription
        .map(|s| auth_subscription::offered(c.paths, s))
        .unwrap_or_default();
    menu(c, stored, (&names, !clis.is_empty()), out)?;
    let answer = ask(input, err, "provider (number or name, blank to cancel): ")?;
    if answer.is_empty() {
        return Ok(None);
    }
    let provider = |chosen: Option<Chosen>| chosen.map(Pick::Provider);
    match select(&names, &answer, !clis.is_empty()) {
        Some(name) if name == SUBSCRIPTION => Ok(Some(Pick::Subscription(clis))),
        Some(name) if name == CUSTOM => Ok(provider(custom(input, err)?)),
        Some(name) if provider::needs_account(&name) && !c.providers.contains_key(&name) => {
            let entry = account_entry(input, err, &name)?;
            Ok(provider(entry.map(|entry| (name, Some(entry)))))
        }
        Some(name) => Ok(provider(Some((name, None)))),
        None => {
            writeln!(err, "unknown provider choice")?;
            Ok(None)
        }
    }
}

/// The subscription branch: pick one of the installed official CLIs and record it if it is
/// signed in. Nothing is asked for and no secret is read.
fn subscription(
    c: &Connect,
    clis: &[&CliAdapter],
    (input, out, err): Io,
) -> Result<Option<String>, AppError> {
    let Some(seams) = c.subscription else {
        return Ok(None);
    };
    for (i, adapter) in clis.iter().enumerate() {
        writeln!(out, "[{}] {} ({})", i + 1, adapter.binary, adapter.provider)?;
    }
    let answer = ask(input, err, "CLI (number or name, blank to cancel): ")?;
    let found = answer.parse::<usize>().map_or_else(
        |_| {
            let id = canonical_provider(&answer);
            clis.iter()
                .find(|a| a.binary == answer || a.provider.eq_ignore_ascii_case(id))
        },
        |n| n.checked_sub(1).and_then(|i| clis.get(i)),
    );
    match found {
        Some(adapter) => {
            let connected = auth_subscription::connect_cli(c.paths, seams, adapter, (out, err))?;
            Ok(connected.then(|| adapter.provider.to_owned()))
        }
        None if answer.is_empty() => Ok(None),
        None => {
            writeln!(err, "unknown CLI choice")?;
            Ok(None)
        }
    }
}

/// Runs `/connect`. Reports the provider whose credential was deleted, and the subscription CLI
/// that was recorded, if either.
pub(in crate::cmd) fn run(
    broker: &CredentialBroker,
    c: &mut Connect,
    io: Io,
    (cancel, active): (&CancelFlag, Option<&ActiveModel>),
) -> Result<Outcome, AppError> {
    let (input, out, err) = io;
    let stored = match credentials::key_presence(c.paths) {
        Ok(stored) => stored,
        Err(e) => {
            writeln!(err, "athena: {e}")?;
            return Ok(Outcome::default());
        }
    };
    let (id, pending) = match choose(c, &stored, (&mut *input, &mut *out, &mut *err))? {
        None => return Ok(Outcome::default()),
        Some(Pick::Subscription(clis)) => {
            let connected = subscription(c, &clis, (input, out, err))?;
            return Ok(Outcome {
                connected,
                ..Outcome::default()
            });
        }
        Some(Pick::Provider(chosen)) => chosen,
    };
    match existing(c, &id, &stored, (&mut *input, &mut *out, &mut *err))? {
        Next::Stop => return Ok(Outcome::default()),
        Next::Deleted => {
            return Ok(Outcome {
                deleted: Some(id),
                ..Outcome::default()
            })
        }
        Next::Go => {}
    }
    let resolved = match &pending {
        Some(entry) => Ok(entry.base_url.clone()),
        None => provider::resolve_base_url(&id, &c.providers),
    };
    let base_url = match resolved.and_then(|url| provider::check_base_url(&id, &url).map(|()| url))
    {
        Ok(url) => url,
        Err(e) => {
            writeln!(err, "athena: {e}")?;
            return Ok(Outcome::default());
        }
    };
    let got = acquire(
        c,
        &id,
        &base_url,
        (&mut *input, &mut *out, &mut *err),
        cancel,
    )?;
    let in_use = active
        .filter(|a| a.provider == id)
        .map(|a| a.model.as_str());
    verify::verify_and_save(
        broker,
        c,
        (&id, &base_url, pending),
        got,
        (out, err),
        (cancel, in_use),
    )?;
    Ok(Outcome::default())
}

/// Makes a just-connected subscription's first entitled concrete model the session's active
/// model, when no model is active and the policy would route it through that subscription, never
/// to a credential billed otherwise. It passes the same policy decision as `/model`, but only the
/// session changes: the saved default is not written. Prints the chosen `provider/model`.
pub(in crate::cmd) fn activate_first(
    broker: &CredentialBroker,
    c: &Connect,
    provider: &str,
    active: &mut Option<ActiveModel>,
    err: &mut dyn Write,
) -> Result<(), AppError> {
    if active.is_some() {
        return Ok(());
    }
    let id = AuthProviderId::new(provider)?;
    let Some((_, ent)) = credentials::subscription::selected(c.paths, &id)? else {
        return Ok(());
    };
    let adapters = c.subscription.map_or(&ADAPTERS[..], |seams| seams.adapters);
    let Some(model) = listed_models(adapters, &id, &ent).into_iter().next() else {
        return Ok(());
    };
    let base_url = provider::resolve_base_url(provider, &c.providers)?;
    let decided = broker.decide(provider, &base_url, "activate", || {
        resolve(c, provider, Some(model.as_str()))
    });
    match decided {
        Ok(resolved) if resolved.route == Route::Credential(AuthType::CliSubscription) => {
            writeln!(err, "active model: {provider}/{model}")?;
            *active = Some(ActiveModel {
                provider: provider.to_owned(),
                model,
                base_url,
            });
        }
        Ok(resolved) => writeln!(
            err,
            "no model activated: policy would use {} for {provider}, not the subscription",
            route_name(resolved.route)
        )?,
        Err(e) => writeln!(err, "athena: {e}")?,
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_terminal_key_is_read_without_echo_and_never_printed() {
        let mut input = std::io::Cursor::new(b"line-not-used\n".to_vec());
        let mut err = Vec::new();
        let key = read_key(&mut input, &mut err, true, || Ok("  sk-hidden\n".into())).unwrap();
        assert_eq!(key.expose(), "sk-hidden");
        assert_eq!(input.position(), 0, "the line reader is untouched");
        assert!(!String::from_utf8(err).unwrap().contains("sk-hidden"));
    }

    #[test]
    fn a_piped_key_is_the_trimmed_line_and_the_no_echo_reader_is_not_used() {
        let mut input = std::io::Cursor::new(b"  sk-piped \nnext\n".to_vec());
        let mut err = Vec::new();
        let no_echo = || -> std::io::Result<String> { panic!("no terminal") };
        let key = read_key(&mut input, &mut err, false, no_echo).unwrap();
        assert_eq!(key.expose(), "sk-piped");
        assert!(!String::from_utf8(err).unwrap().contains("sk-piped"));
    }

    #[test]
    fn the_cloudflare_account_prompt_rejects_path_injection_and_builds_the_url_from_the_template() {
        let good = "0123456789abcdef0123456789abcdef";
        for bad in [
            "../../x",
            "a/b",
            "abc.def",
            &format!("{good}/zzz"),
            "short",
            "",
        ] {
            let mut err = Vec::new();
            let mut input = std::io::Cursor::new(format!("{bad}\n").into_bytes());
            assert!(account_entry(&mut input, &mut err, "cloudflare")
                .unwrap()
                .is_none());
            assert!(String::from_utf8(err)
                .unwrap()
                .contains("invalid account id"));
        }
        let mut input = std::io::Cursor::new(format!("{good}\n").into_bytes());
        let entry = account_entry(&mut input, &mut Vec::new(), "cloudflare")
            .unwrap()
            .unwrap();
        assert_eq!(
            entry.base_url,
            format!("https://api.cloudflare.com/client/v4/accounts/{good}/ai/v1")
        );
    }
}
