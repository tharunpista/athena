//! Connected-only model catalogue: discovery, chat filtering, a lifecycle state machine and a
//! bounded probe engine with semantic HTTP 200 validation. The cache lives in `cache`.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::cancel::CancelFlag;
use crate::config::SecretString;
use crate::error::AppError;
use crate::provider::{self, Agents, ErrorKind, ProviderError};

pub mod cache;
pub mod scan;

/// Model IDs containing any of these are not chat models and are never probed or listed.
pub const NON_CHAT_WORDS: [&str; 15] = [
    "embed",
    "rerank",
    "nemoguard",
    "moderation",
    "guard",
    "clip",
    "safety",
    "content-safety",
    "nvclip",
    "retriever",
    "translate",
    "gliner",
    "pii",
    "detector",
    "calibration",
];

pub fn is_chat_model(id: &str) -> bool {
    let lower = id.to_lowercase();
    !NON_CHAT_WORDS.iter().any(|w| lower.contains(w))
}

/// A connected provider endpoint.
pub struct Target {
    pub provider: String,
    pub base_url: String,
    pub key: Option<SecretString>,
}

// ---- lifecycle ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum State {
    Discovered,
    PendingVerification,
    Probing,
    Verified,
    /// Replied correctly, but only on the slow retry; selectable, not failed.
    Slow,
    Degraded,
    Unavailable,
    Expired,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IllegalTransition {
    pub from: State,
    pub to: State,
}

pub fn transition(from: State, to: State) -> Result<State, IllegalTransition> {
    use State::*;
    let legal = matches!(
        (from, to),
        (Discovered, PendingVerification)
            | (PendingVerification, Probing)
            | (
                Probing,
                Verified | Slow | Degraded | Unavailable | PendingVerification
            )
            | (Verified | Slow | Degraded | Unavailable, Expired)
            | (Slow, PendingVerification)
            | (Degraded | Unavailable | Expired, PendingVerification)
    );
    if legal {
        Ok(to)
    } else {
        Err(IllegalTransition { from, to })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum Cap {
    Advertised,
    Verified,
    #[default]
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Capabilities {
    pub chat: Cap,
    pub streaming: Cap,
    pub structured_output: Cap,
    pub vision: Cap,
    pub audio_in: Cap,
    pub audio_out: Cap,
    pub reasoning: Cap,
    pub coding: Cap,
    pub context_window: Option<u64>,
    pub max_output_tokens: Option<u64>,
}

/// The outcome of one probe. Reasons are fixed strings plus status codes, never body text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Verdict {
    Verified,
    /// A valid reply that needed the slow retry.
    Slow,
    /// 401, or a 401/403 on every probed model: the credential is bad, whatever the model.
    AuthRejected,
    /// 402 or a quota error: the account must be paid up.
    BillingRequired,
    ModelRetired,
    ModelUnentitled,
    /// Transient: retry later.
    Degraded(String),
    /// A 200 (or other reply) that is not a usable completion.
    Malformed(String),
}

impl Verdict {
    fn state(&self) -> State {
        match self {
            Self::Verified => State::Verified,
            Self::Slow => State::Slow,
            Self::Degraded(_) => State::Degraded,
            Self::AuthRejected
            | Self::BillingRequired
            | Self::ModelRetired
            | Self::ModelUnentitled
            | Self::Malformed(_) => State::Unavailable,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelEntry {
    pub id: String,
    pub state: State,
    pub caps: Capabilities,
    /// Unix seconds of the probe.
    pub verified_at: Option<u64>,
    pub latency_ms: Option<u64>,
    pub ttfb_ms: Option<u64>,
    pub verdict: Option<Verdict>,
}

impl ModelEntry {
    pub fn discovered(id: &str) -> Self {
        Self {
            id: id.to_owned(),
            state: State::Discovered,
            caps: Capabilities::default(),
            verified_at: None,
            latency_ms: None,
            ttfb_ms: None,
            verdict: None,
        }
    }

    /// Moves to `next` when the transition is legal; an illegal move leaves the entry as is.
    pub fn advance(self, next: State) -> Self {
        match transition(self.state, next) {
            Ok(state) => Self { state, ..self },
            Err(_) => self,
        }
    }

    pub fn begin_probe(self) -> Self {
        self.advance(State::PendingVerification)
            .advance(State::Probing)
    }

    pub fn finish(self, verdict: Verdict, now: u64, latency_ms: u64, ttfb_ms: u64) -> Self {
        let chat = if matches!(verdict, Verdict::Verified | Verdict::Slow) {
            Cap::Verified
        } else {
            Cap::Unknown
        };
        let target = verdict.state();
        Self {
            caps: Capabilities {
                chat,
                ..self.caps.clone()
            },
            verified_at: Some(now),
            latency_ms: Some(latency_ms),
            ttfb_ms: Some(ttfb_ms),
            verdict: Some(verdict),
            ..self.advance(target)
        }
    }
}

// ---- semantic validation -----------------------------------------------------------------

/// Same family: equal, one contains the other, or the first `-`/`:`/`/` token matches.
pub(crate) fn same_model(requested: &str, returned: &str) -> bool {
    let (a, b) = (requested.to_lowercase(), returned.to_lowercase());
    let head = |s: &str| s.split(['-', ':', '/']).next().unwrap_or("").to_owned();
    a.contains(&b) || b.contains(&a) || head(&a) == head(&b)
}

/// A 200 is only a success when the body holds an assistant message, is not an error in
/// disguise and does not name a completely different model. `accept_reasoning` also takes a non-empty `reasoning_content` as the
/// assistant output (reasoning models that spend a small token budget thinking).
pub fn validate_reply(
    body: &serde_json::Value,
    requested: &str,
    accept_reasoning: bool,
) -> Result<(), &'static str> {
    if body.get("error").is_some_and(|e| !e.is_null()) {
        return Err("error object in HTTP 200");
    }
    let failed_status = match body.get("status") {
        Some(serde_json::Value::String(s)) => {
            matches!(s.to_lowercase().as_str(), "error" | "failed" | "failure")
        }
        Some(serde_json::Value::Number(n)) => n.as_u64().is_some_and(|n| n >= 400),
        _ => false,
    };
    if failed_status && body.get("message").is_some() {
        return Err("failure status in HTTP 200");
    }
    let choice = &body["choices"][0];
    let content = &choice["message"]["content"];
    let delta = &choice["delta"]["content"];
    let reasoning = choice["message"]["reasoning_content"]
        .as_str()
        .is_some_and(|r| accept_reasoning && !r.is_empty());
    let has_message = content.is_string()
        || delta.is_string()
        || choice["message"]["tool_calls"].is_array()
        || reasoning;
    if !has_message {
        return Err("no assistant message in HTTP 200");
    }
    match body["model"].as_str() {
        Some(m) if !same_model(requested, m) => Err("response names a different model"),
        _ => Ok(()),
    }
}

pub(crate) fn judge_error(err: &ProviderError) -> Verdict {
    let degraded = |s: String| Verdict::Degraded(s);
    if err.kind == ErrorKind::BillingRequired {
        return Verdict::BillingRequired;
    }
    match err.status {
        // A 403 refuses the one model asked for (some providers entitle models one by one); only
        // a 401, or every probed model refused, rejects the credential (see `scan_provider`).
        Some(403) => Verdict::ModelUnentitled,
        Some(401) => Verdict::AuthRejected,
        Some(402) => Verdict::BillingRequired,
        Some(410) => Verdict::ModelRetired,
        Some(404) if err.retired_hint => Verdict::ModelRetired,
        Some(404) => Verdict::ModelUnentitled,
        Some(400 | 422) if err.unsupported_hint => Verdict::ModelUnentitled,
        Some(code @ (408 | 429 | 500..=599)) => degraded(format!("HTTP {code}")),
        Some(code) => Verdict::Malformed(format!("HTTP {code}")),
        None => match err.kind {
            ErrorKind::Timeout => degraded("Timeout".into()),
            ErrorKind::NetworkFailure => degraded("NetworkFailure".into()),
            ErrorKind::InvalidProviderUrl => Verdict::Malformed("InvalidProviderUrl".into()),
            _ => Verdict::Malformed("MalformedResponse".into()),
        },
    }
}

// ---- probe engine ------------------------------------------------------------------------

/// Default connect, read and total limit of one probe.
pub const PROBE_TIMEOUT: Duration = Duration::from_secs(5);
/// Limit of the retry that a fast-pass timeout earns.
pub const RETRY_TIMEOUT: Duration = Duration::from_secs(20);
const RETRY_MAX_TOKENS: u32 = 16;
/// Most chat models `/connect` and `/refresh-models` try before giving up on a key.
pub const ON_DEMAND_PROBES: usize = 3;

#[derive(Debug, Clone)]
pub struct ProbeConfig {
    pub max_workers: usize,
    pub per_provider: usize,
    /// At most this many probes start; the rest stay `PendingVerification`.
    pub budget: usize,
    /// Fast pass.
    pub timeout: Duration,
    /// Retry of a fast-pass timeout; a valid reply then is `Slow`.
    pub retry_timeout: Duration,
    /// Tried first when the budget cannot cover every model (previously used ones).
    pub preferred: Vec<String>,
    /// Probe the candidates one at a time in rank order and stop at the first valid reply: a
    /// model the key is not entitled to must not stand in for the whole provider.
    pub until_valid: bool,
}

impl Default for ProbeConfig {
    fn default() -> Self {
        Self {
            max_workers: 6,
            per_provider: 2,
            budget: 200,
            timeout: PROBE_TIMEOUT,
            retry_timeout: RETRY_TIMEOUT,
            preferred: Vec::new(),
            until_valid: false,
        }
    }
}

impl ProbeConfig {
    /// `/connect` and `/refresh-models`: list everything, probe the model in use (if any) first
    /// and then the best ranked, up to `ON_DEMAND_PROBES`, until one replies. A full sweep is
    /// `ProbeConfig::default()`.
    pub fn on_demand(active: Option<&str>) -> Self {
        Self {
            budget: ON_DEMAND_PROBES,
            until_valid: true,
            preferred: active.map(str::to_owned).into_iter().collect(),
            ..Self::default()
        }
    }
}

pub struct Job<'a> {
    pub target: &'a Target,
    pub model: String,
}

pub struct ProbedModel {
    pub entry: ModelEntry,
    /// The provider answered 401 or 403: it refused the key (or just this model).
    pub refused: bool,
}

/// One probe request judged: the verdict and the time to the response headers.
fn probe_once(
    route: &provider::Route,
    job: &Job,
    (limit, max_tokens, accept_reasoning): (Duration, u32, bool),
) -> (Verdict, u64, bool) {
    let sent = (limit, max_tokens);
    match provider::probe_chat(route, job.target.key.as_ref(), &job.model, sent) {
        Ok(r) => {
            let ttfb = r.ttfb.as_millis() as u64;
            match validate_reply(&r.body, &job.model, accept_reasoning) {
                Ok(()) => (Verdict::Verified, ttfb, false),
                Err(why) => (Verdict::Malformed(why.into()), ttfb, false),
            }
        }
        Err(e) => (judge_error(&e), 0, matches!(e.status, Some(401 | 403))),
    }
}

fn job_route<'a>(
    agents: &'a Agents,
    job: &'a Job,
    cancel: &CancelFlag,
) -> Result<provider::Route<'a>, AppError> {
    Ok(agents
        .route(&job.target.provider, &job.target.base_url)?
        .with_cancel(cancel))
}

/// A job whose URL the transport refuses is recorded as degraded with fixed text, and nothing is
/// sent. The scan checks the same target first, so this is a defensive path.
fn refused(job: &Job, now: u64) -> ModelEntry {
    ModelEntry::discovered(&job.model).begin_probe().finish(
        Verdict::Degraded("base_url refused".into()),
        now,
        0,
        0,
    )
}

fn run_job(
    (fast, slow): (&Agents, &Agents),
    job: &Job,
    cfg: &ProbeConfig,
    cancel: &CancelFlag,
    now: u64,
) -> (ModelEntry, bool) {
    let (Ok(fast_route), Ok(slow_route)) =
        (job_route(fast, job, cancel), job_route(slow, job, cancel))
    else {
        return (refused(job, now), false);
    };
    let start = Instant::now();
    let (mut verdict, mut ttfb, mut forbidden) =
        probe_once(&fast_route, job, (cfg.timeout, 1, false));
    let mut total = start.elapsed().as_millis() as u64;
    // Only a timeout earns the retry; any HTTP answer (401, 404, 410, ...) is final.
    if verdict == Verdict::Degraded("Timeout".into()) && !cancel.is_cancelled() {
        let retry = Instant::now();
        let sent = (cfg.retry_timeout, RETRY_MAX_TOKENS, true);
        (verdict, ttfb, forbidden) = probe_once(&slow_route, job, sent);
        total = retry.elapsed().as_millis() as u64;
        if verdict == Verdict::Verified {
            verdict = Verdict::Slow;
        }
    }
    let entry = ModelEntry::discovered(&job.model)
        .begin_probe()
        .finish(verdict, now, total, ttfb);
    (entry, forbidden)
}

enum Claim {
    Job(usize),
    Wait,
    Done,
}

struct Shared<'a> {
    jobs: &'a [Job<'a>],
    queue: Mutex<VecDeque<usize>>,
    busy: Mutex<HashMap<&'a str, usize>>,
    done: Mutex<Vec<(usize, ModelEntry, bool)>>,
    /// Providers whose credential or billing failed: their queued jobs are dropped.
    halted: Mutex<HashSet<&'a str>>,
}

impl<'a> Shared<'a> {
    /// The first queued job whose provider is under its concurrency limit.
    fn claim(&self, per_provider: usize) -> Claim {
        let (Ok(mut queue), Ok(mut busy), Ok(halted)) =
            (self.queue.lock(), self.busy.lock(), self.halted.lock())
        else {
            return Claim::Done;
        };
        queue.retain(|&i| !halted.contains(self.jobs[i].target.provider.as_str()));
        if queue.is_empty() {
            return Claim::Done;
        }
        let free = queue.iter().position(|&i| {
            busy.get(self.jobs[i].target.provider.as_str())
                .copied()
                .unwrap_or(0)
                < per_provider
        });
        let Some(pos) = free else { return Claim::Wait };
        let Some(i) = queue.remove(pos) else {
            return Claim::Done;
        };
        *busy
            .entry(self.jobs[i].target.provider.as_str())
            .or_insert(0) += 1;
        Claim::Job(i)
    }

    fn finish(&self, i: usize, (entry, refused): (ModelEntry, bool)) {
        if matches!(
            entry.verdict,
            Some(Verdict::AuthRejected | Verdict::BillingRequired)
        ) {
            if let Ok(mut halted) = self.halted.lock() {
                halted.insert(self.jobs[i].target.provider.as_str());
            }
        }
        if let Ok(mut busy) = self.busy.lock() {
            if let Some(n) = busy.get_mut(self.jobs[i].target.provider.as_str()) {
                *n = n.saturating_sub(1);
            }
        }
        if let Ok(mut done) = self.done.lock() {
            done.push((i, entry, refused));
        }
    }
}

fn worker(
    shared: &Shared,
    agents: (&Agents, &Agents),
    cfg: &ProbeConfig,
    cancel: &CancelFlag,
    now: u64,
) {
    while !cancel.is_cancelled() {
        match shared.claim(cfg.per_provider.max(1)) {
            Claim::Done => return,
            Claim::Wait => std::thread::sleep(Duration::from_millis(10)),
            Claim::Job(i) => {
                let probed = run_job(agents, &shared.jobs[i], cfg, cancel, now);
                shared.finish(i, probed);
            }
        }
    }
}

/// Probes `jobs` with bounded workers. Cancel stops new probes and returns `Cancelled`; a
/// probe already in flight ends within `cfg.timeout`. One result per job, in job order.
// shortcut: no host-level rate limiting beyond `per_provider`, add one if providers 429.
pub fn probe_all(
    jobs: &[Job],
    cfg: &ProbeConfig,
    cancel: &CancelFlag,
    now: u64,
) -> Result<Vec<ProbedModel>, AppError> {
    let agents = (
        Agents::with_timeout(cfg.timeout),
        Agents::with_timeout(cfg.retry_timeout),
    );
    let shared = Shared {
        jobs,
        queue: Mutex::new((0..jobs.len().min(cfg.budget)).collect()),
        busy: Mutex::new(HashMap::new()),
        done: Mutex::new(Vec::new()),
        halted: Mutex::new(HashSet::new()),
    };
    let workers = cfg.max_workers.clamp(1, jobs.len().max(1));
    std::thread::scope(|s| {
        for _ in 0..workers {
            s.spawn(|| worker(&shared, (&agents.0, &agents.1), cfg, cancel, now));
        }
    });
    if cancel.is_cancelled() {
        return Err(AppError::Cancelled);
    }
    let mut done: HashMap<usize, (ModelEntry, bool)> = shared
        .done
        .into_inner()
        .map_err(|_| AppError::Runtime("probe state poisoned".into()))?
        .into_iter()
        .map(|(i, entry, refused)| (i, (entry, refused)))
        .collect();
    Ok(jobs
        .iter()
        .enumerate()
        .map(|(i, job)| {
            let (entry, refused) = done.remove(&i).unwrap_or_else(|| {
                let pending =
                    ModelEntry::discovered(&job.model).advance(State::PendingVerification);
                (pending, false)
            });
            ProbedModel { entry, refused }
        })
        .collect())
}

#[cfg(test)]
mod tests;
