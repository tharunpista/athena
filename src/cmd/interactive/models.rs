//! `/models`, `/models --failed`, `/refresh-models`, `/verify-model` and `/model`: switch the
//! active model directly or pick from the verified models cached for connected providers.

use std::io::{BufRead, Write};

use super::connect::{ask, env_source, resolve};
use super::{ActiveModel, Connect};
use crate::auth::policy::{self, Request, Route};
use crate::auth::subscription::{listed_models, ADAPTERS};
use crate::auth::{AccountId, AuthProviderId, AuthType};
use crate::broker::{now_unix, CredentialBroker};
use crate::cancel::CancelFlag;
use crate::catalog::cache::{cache_path, Cache, Lookup};
use crate::catalog::scan::{self, entry_code, tags};
use crate::catalog::{Cap, ModelEntry, ProbeConfig, State, Target, Verdict};
use crate::cli::parse_model;
use crate::config::save_default_model;
use crate::credentials;
use crate::error::AppError;
use crate::provider;

type Io<'a> = (&'a mut dyn BufRead, &'a mut dyn Write, &'a mut dyn Write);

const NO_PROVIDERS: &str = "no providers connected — run /connect first";

/// Validates `raw`, saves it as the default model and makes it active. Bad input, or a provider
/// that needs a credential and has no usable one (missing, revoked, expired), changes nothing.
pub(super) fn activate(
    broker: &CredentialBroker,
    c: &Connect,
    raw: &str,
    active: &mut Option<ActiveModel>,
    err: &mut dyn Write,
) -> Result<(), AppError> {
    let parsed = match parse_model(raw) {
        Ok(parsed) => parsed,
        Err(e) => return Ok(writeln!(err, "invalid model: {e}")?),
    };
    let base_url = match provider::resolve_base_url(&parsed.provider, &c.providers) {
        Ok(url) => url,
        Err(e) => return Ok(writeln!(err, "athena: {e}")?),
    };
    // The policy decides first, through the broker; a subscription runs through the vendor CLI and
    // has no key.
    let decided = broker.decide(&parsed.provider, &base_url, "activate", || {
        resolve(c, &parsed.provider, Some(&parsed.model))
    });
    match decided {
        Ok(r)
            if r.key.is_none()
                && r.route != Route::Credential(AuthType::CliSubscription)
                && needs_key(&base_url) =>
        {
            let name = &parsed.provider;
            return Ok(writeln!(
                err,
                "no usable credential for provider `{name}`: run /connect"
            )?);
        }
        Ok(_) => {}
        Err(e) => return Ok(writeln!(err, "athena: {e}")?),
    }
    save_default_model(&c.paths.config_file, &parsed)?;
    *active = Some(ActiveModel {
        provider: parsed.provider,
        model: parsed.model,
        base_url,
    });
    Ok(())
}

/// https needs a credential, except at a connected local endpoint (whose auth mode may be none).
fn needs_key(base_url: &str) -> bool {
    base_url.starts_with("https://") && provider::local_endpoint_flag(base_url).is_none()
}

/// Env, stored or in-session credential, or a configured provider entry. `ATHENA_API_KEY` is not
/// provider-specific, so it never makes every provider count as connected.
fn is_connected(c: &Connect, stored: &std::collections::BTreeSet<String>, name: &str) -> bool {
    c.providers.contains_key(name)
        || c.session_keys.contains_key(name)
        || stored.contains(name)
        || env_source(c, name).is_some()
}

/// A connected provider's request, decided by the broker: its target and the route and account the
/// policy chose. A probe mints its lease from these fields when it runs.
pub(super) struct Probe {
    pub target: Target,
    route: Route,
    account: Option<AccountId>,
}

/// One probe per connected provider. Every decision is audited through `broker` under `purpose`;
/// a provider that cannot be reached without a credential is reported by code and skipped.
pub(super) fn targets(
    broker: &CredentialBroker,
    c: &Connect,
    purpose: &str,
    err: &mut dyn Write,
) -> Result<Vec<Probe>, AppError> {
    credentials::note_generic_key_ignored(c.env, err);
    let stored = match credentials::key_presence(c.paths) {
        Ok(stored) => stored,
        Err(e) => return Ok(writeln!(err, "athena: {e}").map(|()| Vec::new())?),
    };
    let mut out = Vec::new();
    for name in provider::all_providers(&c.providers) {
        if !is_connected(c, &stored, &name) {
            continue;
        }
        let base_url = match provider::resolve_base_url(&name, &c.providers) {
            Ok(url) => url,
            Err(e) => {
                writeln!(err, "{name}: {e}")?;
                continue;
            }
        };
        let decided = broker.decide(&name, &base_url, purpose, || resolve(c, &name, None));
        let resolved = match decided {
            Ok(resolved) => resolved,
            Err(e) => {
                writeln!(err, "{name}: {e}")?;
                continue;
            }
        };
        // A subscription is listed by `list_subscriptions`, not probed over HTTP.
        if resolved.route == Route::Credential(AuthType::CliSubscription) {
            continue;
        }
        let (route, account, key) = (resolved.route, resolved.account, resolved.key);
        if key.is_none() && needs_key(&base_url) {
            writeln!(err, "{name}: NoCredential")?;
            continue;
        }
        out.push(Probe {
            target: Target {
                provider: name,
                base_url,
                key,
            },
            route,
            account,
        });
    }
    Ok(out)
}

/// Runs `probe` under a lease minted for it: the lease is checked live and holds its slot until
/// `probe` returns, and the probe's key copy is dropped with it.
pub(super) fn under_lease<T>(
    broker: &CredentialBroker,
    probe: &Probe,
    purpose: &str,
    run: impl FnOnce(&Target) -> Result<T, AppError>,
) -> Result<T, AppError> {
    let target = &probe.target;
    let lease = broker.mint(
        probe.route,
        target.key.as_ref(),
        &target.provider,
        probe.account.as_ref(),
        purpose,
    )?;
    lease.ensure_live(now_unix())?;
    run(target)
}

/// Each target's cached models; a miss is skipped. In an expired listing a `Verified` or `Slow`
/// verdict is stale, so that model is back to ready; failed ones stay failed.
fn cached(c: &Connect, probes: &[Probe]) -> Vec<(String, Vec<ModelEntry>)> {
    let home = &c.paths.athena_home;
    let (fp, cache, now) = (
        scan::fp_key(home),
        Cache::load(&cache_path(home)),
        scan::now_unix(),
    );
    probes
        .iter()
        .map(|p| &p.target)
        .filter_map(
            |t| match cache.lookup(&scan::cache_key(&fp, t), now, false) {
                Lookup::Fresh(models) => Some((t.provider.clone(), models)),
                Lookup::Expired(models) => Some((
                    t.provider.clone(),
                    models.into_iter().map(unstale).collect(),
                )),
                Lookup::Miss => None,
            },
        )
        .collect()
}

fn unstale(m: ModelEntry) -> ModelEntry {
    match m.verdict {
        Some(Verdict::Verified | Verdict::Slow) => ModelEntry {
            state: State::PendingVerification,
            verdict: None,
            latency_ms: None,
            ..m
        },
        _ => m,
    }
}

/// Verified, slow and not-yet-probed models can be chosen; failed ones cannot.
fn selectable(m: &ModelEntry) -> bool {
    match m.state {
        State::Verified => m.caps.chat == Cap::Verified,
        State::Slow => true,
        State::PendingVerification => m.verdict.is_none(),
        _ => false,
    }
}

/// A model's status tag: `[verified 420ms]`, `[slow 12.1s]` or `[ready]` (listed, not yet used).
fn status_tag(m: &ModelEntry) -> String {
    match (m.state, m.latency_ms) {
        (State::Slow, Some(ms)) => format!("[slow {:.1}s]", ms as f64 / 1000.0),
        (State::Slow, None) => "[slow]".into(),
        (State::PendingVerification, _) => "[ready]".into(),
        (_, Some(ms)) => format!("[verified {ms}ms]"),
        (_, None) => "[verified]".into(),
    }
}

/// `provider/model` of every selectable model (verified first, then slow, then
/// ready), printed grouped by provider.
fn list_verified(
    c: &Connect,
    probes: &[Probe],
    out: &mut dyn Write,
) -> Result<Vec<String>, AppError> {
    let mut entries = Vec::new();
    for (name, models) in cached(c, probes) {
        let mut good: Vec<&ModelEntry> = models.iter().filter(|m| selectable(m)).collect();
        good.sort_by_key(|m| match m.state {
            State::Verified => 0,
            State::Slow => 1,
            _ => 2,
        });
        if good.is_empty() {
            continue;
        }
        writeln!(out, "{name}")?;
        for m in good {
            entries.push(format!("{name}/{}", m.id));
            let shown = [tags(&m.caps), status_tag(m)].join(" ");
            writeln!(out, "  {}. {} {}", entries.len(), m.id, shown.trim_start())?;
        }
    }
    Ok(entries)
}

/// Each active subscription with the models its CLI is expected to serve. Nothing is claimed to
/// work: only a finished CLI turn shows that. Returns whether any was listed.
fn list_subscriptions(c: &Connect, out: &mut dyn Write) -> Result<bool, AppError> {
    let mut any = false;
    let mut providers: Vec<AuthProviderId> = credentials::subscription::list_entitlements(c.paths)?
        .into_iter()
        .map(|(provider, _, _)| provider)
        .collect();
    providers.dedup();
    for provider in providers {
        // Shown only when the policy would route this provider to its subscription.
        let request = Request {
            provider: &provider,
            model: None,
            requested: Some(AuthType::CliSubscription),
            generic_key: false,
            session_key: None,
        };
        if policy::decide(c.paths, c.env, &request).is_err() {
            continue;
        }
        let Some((_, ent)) = credentials::subscription::selected(c.paths, &provider)? else {
            continue;
        };
        writeln!(out, "{provider} (subscription)")?;
        let adapters = c.subscription.map_or(&ADAPTERS[..], |seams| seams.adapters);
        let listed = listed_models(adapters, &provider, &ent);
        writeln!(out, "  models: {}", listed.join(", "))?;
        writeln!(out, "  subscription: use -m {provider}/<model>")?;
        any = true;
    }
    Ok(any)
}

/// Models that are not verified, unavailable or retired, each with a fixed code.
fn failed(
    broker: &CredentialBroker,
    c: &Connect,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<(), AppError> {
    let targets = targets(broker, c, "list", err)?;
    let mut any = false;
    for (name, models) in cached(c, &targets) {
        for m in models.iter().filter(|m| !selectable(m)) {
            any = true;
            writeln!(out, "{name}/{} {}", m.id, entry_code(m))?;
        }
    }
    if !any {
        writeln!(err, "no failed models cached")?;
    }
    Ok(())
}

pub(super) fn run(
    broker: &CredentialBroker,
    c: &Connect,
    arg: &str,
    active: &mut Option<ActiveModel>,
    (input, out, err): Io,
) -> Result<(), AppError> {
    match arg {
        "--failed" => return failed(broker, c, out, err),
        "" => {}
        _ => return activate(broker, c, arg, active, err),
    }
    let targets = targets(broker, c, "list", err)?;
    let subscribed = list_subscriptions(c, out)?;
    if targets.is_empty() && !subscribed {
        return Ok(writeln!(err, "{NO_PROVIDERS}")?);
    }
    let entries = list_verified(c, &targets, out)?;
    if entries.is_empty() && subscribed {
        return Ok(());
    }
    if entries.is_empty() {
        return Ok(writeln!(
            err,
            "no verified models cached — run /refresh-models"
        )?);
    }
    let answer = ask(
        input,
        err,
        "model (number or provider/model, blank to cancel): ",
    )?;
    if answer.is_empty() {
        return Ok(());
    }
    match answer.parse::<usize>() {
        Ok(n) => match n.checked_sub(1).and_then(|i| entries.get(i)) {
            Some(entry) => activate(broker, c, entry, active, err),
            None => Ok(writeln!(err, "unknown model choice")?),
        },
        Err(_) => activate(broker, c, &answer, active, err),
    }
}

/// `/refresh-models`: a fresh listing of connected providers, bypassing the cache. Only the active
/// model is probed; `--probe` sweeps every chat model.
pub(super) fn refresh(
    broker: &CredentialBroker,
    c: &Connect,
    arg: &str,
    (cancel, active): (&CancelFlag, Option<&ActiveModel>),
    (out, err): (&mut dyn Write, &mut dyn Write),
) -> Result<(), AppError> {
    let sweep = match arg {
        "" => false,
        "--probe" => true,
        _ => return Ok(writeln!(err, "usage: /refresh-models [--probe]")?),
    };
    let targets = targets(broker, c, "refresh", err)?;
    // A subscription has nothing to fetch or probe: its list is the stored entitlement.
    let subscribed = list_subscriptions(c, out)?;
    if targets.is_empty() && !subscribed {
        return Ok(writeln!(err, "{NO_PROVIDERS}")?);
    }
    for probe in &targets {
        let t = &probe.target;
        let in_use = active.filter(|a| a.provider == t.provider);
        let cfg = if sweep {
            ProbeConfig::default()
        } else {
            ProbeConfig::on_demand(in_use.map(|a| a.model.as_str()))
        };
        let outcome = under_lease(broker, probe, "refresh", |t| {
            scan::refresh_target(c.http, &c.paths.athena_home, t, &cfg, cancel)
        });
        match outcome {
            Ok((good, bad, probe_timed_out)) => {
                writeln!(out, "{}: {good} verified, {bad} not verified", t.provider)?;
                if probe_timed_out {
                    writeln!(out, "{}: {}", t.provider, scan::PROBE_TIMEOUT_NOTE)?;
                }
            }
            Err(AppError::Cancelled) => return Err(AppError::Cancelled),
            Err(e) => writeln!(err, "{}: refresh failed ({e})", t.provider)?,
        }
    }
    Ok(())
}

/// `/verify-model <provider/model>`: one live chat probe of a model on a connected provider. Its
/// verdict is recorded in the cache; one line shows the fixed code (and latency when usable).
pub(super) fn verify(
    broker: &CredentialBroker,
    c: &Connect,
    arg: &str,
    cancel: &CancelFlag,
    (out, err): (&mut dyn Write, &mut dyn Write),
) -> Result<(), AppError> {
    const USAGE: &str = "usage: /verify-model <provider/model> (a connected provider)";
    let Ok(parsed) = parse_model(arg) else {
        return Ok(writeln!(err, "{USAGE}")?);
    };
    let Some(probe) = targets(broker, c, "verify", err)?
        .into_iter()
        .find(|p| p.target.provider == parsed.provider)
    else {
        return Ok(writeln!(err, "{USAGE}")?);
    };
    let verdict = under_lease(broker, &probe, "verify", |target| {
        scan::verify_model(&c.paths.athena_home, target, &parsed.model, cancel)
    });
    match verdict {
        Ok((verdict @ (Verdict::Verified | Verdict::Slow), ms)) => {
            writeln!(out, "{arg}: {} {ms}ms", scan::code(&verdict))?
        }
        Ok((verdict, _)) => writeln!(out, "{arg}: {}", scan::code(&verdict))?,
        Err(AppError::Cancelled) => return Err(AppError::Cancelled),
        Err(e) => writeln!(err, "{arg}: verify failed ({e})")?,
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::SecretString;

    fn entry(state: State, verdict: Option<Verdict>, latency_ms: Option<u64>) -> ModelEntry {
        ModelEntry {
            state,
            verdict,
            latency_ms,
            ..ModelEntry::discovered("m")
        }
    }

    #[test]
    fn slow_and_ready_models_are_selectable_and_labelled_failed_ones_are_not() {
        let slow = entry(State::Slow, Some(Verdict::Slow), Some(12_400));
        let unverified = entry(State::PendingVerification, None, None);
        assert!(selectable(&slow) && selectable(&unverified));
        assert_eq!(status_tag(&slow), "[slow 12.4s]");
        assert_eq!(status_tag(&unverified), "[ready]");
        let fast = entry(State::Verified, Some(Verdict::Verified), Some(420));
        assert_eq!(status_tag(&fast), "[verified 420ms]");
        for failed in [
            entry(
                State::Degraded,
                Some(Verdict::Degraded("Timeout".into())),
                None,
            ),
            entry(State::Unavailable, Some(Verdict::AuthRejected), None),
            entry(State::Expired, None, None),
        ] {
            assert!(!selectable(&failed), "{failed:?}");
        }
    }

    #[test]
    fn expired_entries_keep_terminal_verdicts_and_otherwise_read_expired() {
        for (verdict, code) in [
            (Verdict::ModelRetired, "ModelRetired"),
            (Verdict::ModelUnentitled, "ModelUnentitled"),
            (Verdict::AuthRejected, "AuthRejected"),
            (Verdict::BillingRequired, "BillingRequired"),
        ] {
            assert_eq!(
                entry_code(&entry(State::Expired, Some(verdict), None)),
                code
            );
        }
        assert_eq!(entry_code(&entry(State::Expired, None, None)), "Expired");
        let timeout = Verdict::Degraded("Timeout".into());
        assert_eq!(
            entry_code(&entry(State::Expired, Some(timeout), None)),
            "Expired"
        );
    }

    const KEY: &str = "sk-test-MODELGATE-0001";

    struct Home(std::path::PathBuf);

    impl Drop for Home {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn setup(tag: &str) -> (Home, crate::config::AppPaths) {
        let dir = std::env::temp_dir().join(format!("athena-model-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let paths = crate::config::AppPaths {
            athena_home: dir.clone(),
            config_file: dir.join("config.toml"),
            sessions_dir: dir.clone(),
        };
        crate::auth::tests_policy::any_for_local_ids(&paths);
        (Home(dir), paths)
    }

    fn current() -> Option<ActiveModel> {
        Some(ActiveModel {
            provider: "ollama".into(),
            model: "before".into(),
            base_url: "http://127.0.0.1:11434/v1".into(),
        })
    }

    /// Runs `/model <raw>` and returns the active model afterwards, stderr and whether config was saved.
    fn choose(paths: &crate::config::AppPaths, raw: &str) -> (Option<ActiveModel>, String, bool) {
        let http = provider::Agents::new(5);
        let c = Connect {
            providers: std::collections::BTreeMap::new(),
            paths,
            http: &http,
            env: &|_| None,
            session_keys: std::collections::BTreeMap::new(),
            subscription: None,
        };
        let mut active = current();
        let mut err = Vec::new();
        let broker = CredentialBroker::new();
        activate(&broker, &c, raw, &mut active, &mut err).unwrap();
        let saved = paths.config_file.exists();
        (active, String::from_utf8(err).unwrap(), saved)
    }

    #[test]
    fn a_revoked_provider_is_refused_and_the_active_model_is_unchanged() {
        use crate::auth::{AccountId, AuthProviderId};
        let (_home, paths) = setup("revoked");
        credentials::save_credential(&paths, "openai", &SecretString::new(KEY.into())).unwrap();
        let (id, account) = (AuthProviderId::new("openai").unwrap(), AccountId::default());
        let fp = crate::scanner::FingerprintKey::unkeyed();
        credentials::revoke_credential(&paths, &fp, &id, &account).unwrap();
        let (active, err, saved) = choose(&paths, "openai/gpt-4o");
        assert_eq!(active.map(|a| a.model).as_deref(), Some("before"));
        assert!(err.contains("revoked") && !err.contains(KEY), "{err}");
        assert!(!saved, "a refused choice must not become the default");
    }

    #[test]
    fn a_provider_with_no_credential_is_refused_and_a_usable_one_activates() {
        let (_home, paths) = setup("missing");
        let (active, err, saved) = choose(&paths, "openai/gpt-4o");
        assert_eq!(active.map(|a| a.model).as_deref(), Some("before"));
        assert!(
            err.contains("openai") && err.contains("athena auth login openai"),
            "{err}"
        );
        assert!(!saved);
        credentials::save_credential(&paths, "openai", &SecretString::new(KEY.into())).unwrap();
        let (active, err, saved) = choose(&paths, "openai/gpt-4o");
        assert_eq!(active.map(|a| a.model), Some("gpt-4o".to_owned()), "{err}");
        assert!(saved);
    }

    #[test]
    fn a_local_provider_that_needs_no_key_still_activates() {
        let (_home, paths) = setup("local");
        let (active, err, saved) = choose(&paths, "ollama/llama3");
        assert_eq!(active.map(|a| a.model), Some("llama3".to_owned()), "{err}");
        assert!(saved);
    }
}
