//! One provider's live verification scan, cache storage, and the fixed codes and tags shown for
//! its results. Nothing here carries a key, a header or a response body.

use std::io::Write;
use std::path::Path;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub use super::cache::CRED_LABEL;
use super::cache::{cache_path, ttl_secs, Cache, CacheKey};
use super::{
    is_chat_model, judge_error, probe_all, same_model, Cap, Capabilities, Job, ModelEntry,
    ProbeConfig, ProbedModel, State, Target, Verdict, PROBE_TIMEOUT,
};
use crate::auth::{AccountId, AuthProviderId};
use crate::cancel::CancelFlag;
use crate::config::SecretString;
use crate::error::AppError;
use crate::provider::{self, Agents, ChatTurn};
use crate::scanner::{self, FingerprintKey};
use crate::vault;

/// The API version part of every cache key this client writes.
pub const API_VERSION: &str = "1";

pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Fixed strings only: the reason text inside a verdict is never shown.
pub fn code(verdict: &Verdict) -> &'static str {
    match verdict {
        Verdict::Verified => "Verified",
        Verdict::Slow => "Slow",
        Verdict::AuthRejected => "AuthRejected",
        Verdict::BillingRequired => "BillingRequired",
        Verdict::ModelRetired => "ModelRetired",
        Verdict::ModelUnentitled => "ModelUnentitled",
        Verdict::Degraded(r) if r == "Timeout" => "Timeout",
        Verdict::Degraded(r) if r == "NetworkFailure" => "NetworkFailure",
        Verdict::Degraded(_) => "Degraded",
        Verdict::Malformed(r) if r == "NotChat" => "NotChat",
        Verdict::Malformed(_) => "Malformed",
    }
}

pub fn entry_code(entry: &ModelEntry) -> &'static str {
    match (&entry.verdict, entry.state) {
        // A terminal verdict outlives a stale listing: the model is still retired or refused.
        (
            Some(
                v @ (Verdict::ModelRetired
                | Verdict::ModelUnentitled
                | Verdict::AuthRejected
                | Verdict::BillingRequired),
            ),
            _,
        ) => code(v),
        (_, State::Expired) => "Expired",
        (Some(v), _) => code(v),
        (None, _) => "Unverified",
    }
}

/// Only `Verified` capabilities; advertised or unknown ones are never tagged.
pub fn tags(caps: &Capabilities) -> String {
    let v = |c: Cap| c == Cap::Verified;
    [
        (v(caps.coding), "[coding]"),
        (v(caps.reasoning), "[reasoning]"),
        (v(caps.chat), "[chat]"),
        (v(caps.vision), "[image]"),
        (v(caps.audio_in) || v(caps.audio_out), "[audio]"),
    ]
    .iter()
    .filter_map(|(on, tag)| on.then_some(*tag))
    .collect::<Vec<_>>()
    .join(" ")
}

/// Key material from the vault, so credential ids agree across processes; a process-wide key when
/// there is no vault (a credential that only lives in the environment).
pub fn fp_key(home: &Path) -> FingerprintKey {
    vault::env_fingerprint_material(home)
        .map(|m| FingerprintKey::from_material(&m[..]))
        .unwrap_or_else(scanner::active_key)
}

pub fn cache_key(fp: &FingerprintKey, target: &Target) -> CacheKey {
    let key = target.key.as_ref().map(SecretString::expose);
    CacheKey::with_fingerprint(fp, &target.provider, &target.base_url, key, API_VERSION)
}

/// What an OAuth session's cache entries are keyed by: its identity, not a token, so they stay
/// findable after the access token rotates or is wiped.
fn session_ident(provider: &AuthProviderId, account: &AccountId) -> String {
    format!("oauth-session:{provider}/{account}")
}

/// What a CLI subscription's cache entries are keyed by: its identity, as for an OAuth session.
pub fn subscription_ident(provider: &AuthProviderId, account: &AccountId) -> String {
    format!("cli-subscription:{provider}/{account}")
}

pub fn session_cache_key(
    fp: &FingerprintKey,
    (provider, account): (&AuthProviderId, &AccountId),
    base_url: &str,
) -> CacheKey {
    let ident = session_ident(provider, account);
    CacheKey::with_fingerprint(fp, provider.as_str(), base_url, Some(&ident), API_VERSION)
}

const PRIORITY_MARKERS: [&str; 6] = ["flagship", "pro", "coding", "code", "reasoning", "large"];

/// Probe order: `preferred` (active or previously used) models, then names with a priority
/// marker, then the rest; each group keeps its incoming order.
pub fn rank_models(ids: Vec<String>, preferred: &[String]) -> Vec<String> {
    let group = |id: &String| {
        let lower = id.to_lowercase();
        if preferred.contains(id) {
            0
        } else {
            u8::from(!PRIORITY_MARKERS.iter().any(|m| lower.contains(m))) + 1
        }
    };
    let mut ranked = ids;
    ranked.sort_by_key(group);
    ranked
}

/// The unprobed state of a listed model: shown as `Unverified`, selectable.
fn unverified(id: &str) -> ModelEntry {
    ModelEntry::discovered(id).advance(State::PendingVerification)
}

/// A rejected credential or an unpaid account, as a fixed code: nothing else about it is shown.
/// A 401 rejects the credential; a 403 only refuses its model, unless every probed model got one.
fn account_failure(probed: &[ProbedModel], provider: &str) -> Option<AppError> {
    let rejected = || provider::auth_rejected_message(None, provider);
    let message = probed
        .iter()
        .find_map(|p| match p.entry.verdict {
            Some(Verdict::AuthRejected) => Some(rejected()),
            Some(Verdict::BillingRequired) => {
                Some("BillingRequired: check the API key and billing".to_owned())
            }
            _ => None,
        })
        .or_else(|| (!probed.is_empty() && probed.iter().all(|p| p.refused)).then(rejected))?;
    Some(AppError::Runtime(message))
}

/// Probes `jobs` one by one and stops after the first model whose refusal is not about that model
/// alone (a valid reply, a bad key, billing, a timeout).
fn probe_until_valid(
    jobs: &[Job],
    cfg: &ProbeConfig,
    cancel: &CancelFlag,
    now: u64,
) -> Result<Vec<ProbedModel>, AppError> {
    let mut probed = Vec::new();
    for job in jobs {
        let mut one = probe_all(std::slice::from_ref(job), cfg, cancel, now)?;
        let Some(next) = one.pop() else { break };
        let model_only = matches!(
            next.entry.verdict,
            Some(Verdict::ModelUnentitled | Verdict::ModelRetired)
        );
        probed.push(next);
        if !model_only {
            break;
        }
    }
    Ok(probed)
}

/// Lists `target`'s models and probes the best `cfg.budget` chat ones (at least one, so the
/// credential is always checked: a listing alone can accept any key); the other chat models stay
/// `PendingVerification` (shown `[ready]`) and the rest are recorded as `NotChat`. With
/// `cfg.until_valid` the candidates are tried in rank order until one replies. Only `target` is
/// contacted. A rejected credential or billing failure stops the scan and is returned as an error.
pub fn scan_provider(
    agents: &Agents,
    target: &Target,
    cfg: &ProbeConfig,
    cancel: &CancelFlag,
) -> Result<Vec<ModelEntry>, AppError> {
    let route = agents.route(&target.provider, &target.base_url)?;
    let ids = provider::list_models_with(&route, target.key.as_ref())?;
    let now = now_unix();
    let (chat, other): (Vec<String>, Vec<String>) = ids
        .into_iter()
        .map(|id| id.trim().to_owned())
        .filter(|id| !id.is_empty())
        .partition(|id| is_chat_model(id));
    let chat = rank_models(chat, &cfg.preferred);
    let cfg = &ProbeConfig {
        budget: cfg.budget.max(1),
        ..cfg.clone()
    };
    let jobs: Vec<Job> = chat
        .iter()
        .take(cfg.budget)
        .map(|model| Job {
            target,
            model: model.clone(),
        })
        .collect();
    let probed = if cfg.until_valid {
        probe_until_valid(&jobs, cfg, cancel, now)?
    } else {
        probe_all(&jobs, cfg, cancel, now)?
    };
    if let Some(failure) = account_failure(&probed, &target.provider) {
        return Err(failure);
    }
    let mut entries: Vec<ModelEntry> = probed.into_iter().map(|p| p.entry).collect();
    entries.extend(chat.iter().skip(entries.len()).map(|id| unverified(id)));
    entries.extend(other.iter().map(|id| {
        let verdict = Verdict::Malformed("NotChat".into());
        ModelEntry::discovered(id)
            .begin_probe()
            .finish(verdict, now, 0, 0)
    }));
    Ok(entries)
}

/// Runs one read-modify-write of the cache file under the vault's cross-process lock.
fn locked<T>(home: &Path, change: impl FnOnce(&Path) -> std::io::Result<T>) -> std::io::Result<T> {
    let _lock = vault::Lock::acquire(home)
        .map_err(|_| std::io::Error::other("could not lock the model cache"))?;
    change(&cache_path(home))
}

/// Replaces `key`'s entry in the cache file with `models`; the file is swapped atomically. A file
/// that exists but is unusable is an error and is not overwritten.
pub fn store(home: &Path, key: CacheKey, models: Vec<ModelEntry>) -> std::io::Result<()> {
    std::fs::create_dir_all(home)?;
    // The listing is fresh the moment it was fetched; only a verdict has its own age.
    let now = now_unix();
    let ttl = ttl_secs(&key.provider);
    let models = models
        .into_iter()
        .map(|m| expire_verdict(m, now, ttl))
        .collect();
    locked(home, |path| {
        let cache = Cache::load_strict(path)?.unwrap_or_default();
        cache.put(key, models, now).save(path)
    })
}

/// A `Verified` or `Slow` verdict past its TTL falls back to ready, so the model stays
/// selectable and the rest of the listing is not hidden with it.
fn expire_verdict(m: ModelEntry, now: u64, ttl: u64) -> ModelEntry {
    let stale = m.verified_at.is_some_and(|t| now >= t.saturating_add(ttl));
    let positive = matches!(m.verdict, Some(Verdict::Verified | Verdict::Slow));
    if stale && positive {
        unverified(&m.id)
    } else {
        m
    }
}

/// Drops every entry made with the credential id `credential`.
pub fn purge(home: &Path, credential: &str) -> std::io::Result<()> {
    purge_all(home, &[credential.to_owned()])
}

/// Drops the entries of an OAuth session (whatever token they were made with) and, when given,
/// those made with `access_token` itself, in one locked write.
pub fn purge_session(
    home: &Path,
    ids: (&AuthProviderId, &AccountId),
    access_token: Option<&str>,
) -> std::io::Result<()> {
    let fp = fp_key(home);
    let session = fp.opaque_id(CRED_LABEL, &session_ident(ids.0, ids.1));
    let token = access_token.map(|t| fp.opaque_id(CRED_LABEL, t));
    purge_all(
        home,
        &[Some(session), token]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>(),
    )
}

/// Drops the entries made under a CLI subscription's identity.
pub fn purge_subscription(
    home: &Path,
    (provider, account): (&AuthProviderId, &AccountId),
) -> std::io::Result<()> {
    let ident = subscription_ident(provider, account);
    purge_all(home, &[fp_key(home).opaque_id(CRED_LABEL, &ident)])
}

/// Drops every entry cached for a local endpoint (its provider and URL), made with its token or
/// without one.
pub fn purge_local(home: &Path, provider: &AuthProviderId, base_url: &str) -> std::io::Result<()> {
    if !cache_path(home).exists() {
        return Ok(());
    }
    let key = CacheKey::with_fingerprint(
        &fp_key(home),
        provider.as_str(),
        base_url,
        None,
        API_VERSION,
    );
    locked(home, |path| match Cache::load_strict(path)? {
        Some(cache) => cache.purge_endpoint(&key).save(path),
        None => Ok(()),
    })
}

fn purge_all(home: &Path, credentials: &[String]) -> std::io::Result<()> {
    if !cache_path(home).exists() {
        return Ok(());
    }
    locked(home, |path| match Cache::load_strict(path)? {
        Some(cache) => credentials
            .iter()
            .fold(cache, |c, id| c.purge_credential(id))
            .save(path),
        None => Ok(()),
    })
}

/// `fresh` with every chat model that was only listed (not probed now) given back the verdict,
/// state, latency and time already cached for it. Models missing from `fresh` are dropped.
pub fn merge_cached(home: &Path, target: &Target, fresh: Vec<ModelEntry>) -> Vec<ModelEntry> {
    let key = cache_key(&fp_key(home), target);
    let previous = Cache::load(&cache_path(home)).models(&key);
    fresh
        .into_iter()
        .map(|m| match previous.iter().find(|p| p.id == m.id) {
            Some(p) if m.verdict.is_none() && p.verdict.is_some() && is_chat_model(&p.id) => {
                p.clone()
            }
            _ => m,
        })
        .collect()
}

/// Fixed status text for a refresh whose validation probe timed out.
pub const PROBE_TIMEOUT_NOTE: &str =
    "validation probe timed out; models are listed as ready, not verified";

fn timed_out(m: &ModelEntry) -> bool {
    m.verdict == Some(Verdict::Degraded("Timeout".into()))
}

/// Live listing of `target` bypassing the cache (probing as `cfg` allows), merged with what is
/// cached, then an atomic cache update. Returns `(verified, not verified, probe timed out)` over
/// the merged list. A timed-out probe verifies nothing: its models are stored as ready.
pub fn refresh_target(
    agents: &Agents,
    home: &Path,
    target: &Target,
    cfg: &ProbeConfig,
    cancel: &CancelFlag,
) -> Result<(usize, usize, bool), AppError> {
    let fresh = scan_provider(agents, target, cfg, cancel)?;
    let probe_timed_out = fresh.iter().any(timed_out);
    let fresh = fresh
        .into_iter()
        .map(|m| if timed_out(&m) { unverified(&m.id) } else { m })
        .collect();
    let entries = merge_cached(home, target, fresh);
    let verified = entries
        .iter()
        .filter(|m| matches!(m.state, State::Verified | State::Slow))
        .count();
    let total = entries.len();
    store(home, cache_key(&fp_key(home), target), entries)
        .map_err(|_| AppError::Runtime("could not update the model cache".into()))?;
    Ok((verified, total - verified, probe_timed_out))
}

/// The verdict a finished chat turn teaches: a reply is `Verified` (`Slow` past the probe
/// timeout) unless it names another model; only a retired model or a 403 (which refuses this
/// model, not the key) is a model-level failure. Any other error (wrong URL, unsupported parameter, bad key, rate
/// limit, dropped connection) says nothing certain about the model.
fn learned(result: &Result<ChatTurn, AppError>, model: &str, latency: Duration) -> Option<Verdict> {
    match result {
        Ok(turn) if turn.model.as_deref().is_some_and(|m| !same_model(model, m)) => None,
        Ok(_) if latency > PROBE_TIMEOUT => Some(Verdict::Slow),
        Ok(_) => Some(Verdict::Verified),
        Err(AppError::Provider(e)) => Some(judge_error(e)).filter(|v| match v {
            Verdict::ModelRetired => true,
            Verdict::ModelUnentitled => e.status == Some(403),
            _ => false,
        }),
        Err(_) => None,
    }
}

/// Runs `send` (one chat request) and records what it taught about `model` in the cache entry
/// that already lists it. Latency is the time to the first streamed text, else the whole call.
/// The turn's result is returned untouched; a failed cache write only prints a fixed notice.
pub fn chat_recorded(
    home: &Path,
    (provider, base_url, key): (&str, &str, Option<&SecretString>),
    model: &str,
    on_delta: &mut dyn FnMut(&str) -> Result<(), AppError>,
    send: impl FnOnce(&mut dyn FnMut(&str) -> Result<(), AppError>) -> Result<ChatTurn, AppError>,
) -> Result<ChatTurn, AppError> {
    let start = Instant::now();
    let mut first = None;
    let result = send(&mut |text| {
        first.get_or_insert_with(|| start.elapsed());
        on_delta(text)
    });
    let latency = first.unwrap_or_else(|| start.elapsed());
    if let Some(verdict) = learned(&result, model, latency) {
        let target = Target {
            provider: provider.to_owned(),
            base_url: base_url.to_owned(),
            key: key.map(|k| SecretString::new(k.expose().to_owned())),
        };
        let ms = latency.as_millis() as u64;
        if record(home, &target, model, verdict, ms).is_err() {
            let _ = writeln!(
                std::io::stderr(),
                "athena: could not update the model cache"
            );
        }
    }
    result
}

/// One live probe of `model`, its verdict recorded in the cache entry that lists it, and the
/// verdict with its latency in milliseconds returned.
pub fn verify_model(
    home: &Path,
    target: &Target,
    model: &str,
    cancel: &CancelFlag,
) -> Result<(Verdict, u64), AppError> {
    let jobs = [Job {
        target,
        model: model.to_owned(),
    }];
    let probed = probe_all(&jobs, &ProbeConfig::default(), cancel, now_unix())?.remove(0);
    let entry = probed.entry;
    let verdict = entry
        .verdict
        .ok_or_else(|| AppError::Runtime("the probe gave no verdict".into()))?;
    let ms = entry.latency_ms.unwrap_or(0);
    if record(home, target, model, verdict.clone(), ms).is_err() {
        let _ = writeln!(
            std::io::stderr(),
            "athena: could not update the model cache"
        );
    }
    Ok((verdict, ms))
}

pub(super) fn record(
    home: &Path,
    target: &Target,
    model: &str,
    verdict: Verdict,
    latency_ms: u64,
) -> std::io::Result<()> {
    // No cache: nothing lists the model yet, so there is nothing to lock or update.
    if !cache_path(home).exists() {
        return Ok(());
    }
    let entry = ModelEntry::discovered(model).begin_probe().finish(
        verdict,
        now_unix(),
        latency_ms,
        latency_ms,
    );
    let key = cache_key(&fp_key(home), target);
    // An unreadable cache is an error, never overwritten.
    locked(home, |path| match Cache::load_strict(path)? {
        Some(cache) => cache
            .update_model(&key, entry)
            .map_or(Ok(()), |c| c.save(path)),
        None => Ok(()),
    })
}
