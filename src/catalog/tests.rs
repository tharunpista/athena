use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use super::cache::{cache_path, ttl_secs, Cache, CacheKey, Lookup, SCHEMA_VERSION};
use super::*;
use crate::cancel::CancelFlag;
use crate::provider::Agents;
use crate::scanner::FingerprintKey;

// ---- a loopback mock HTTP server -------------------------------------------------------

enum Reply {
    Respond(u16, String),
    Stall,
}

struct Mock {
    base: String,
    hits: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
}

impl Mock {
    fn start(handler: impl Fn(&str) -> Reply + Send + Sync + 'static) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let base = format!("http://{}/v1", listener.local_addr().unwrap());
        let (hits, stop) = (
            Arc::new(AtomicUsize::new(0)),
            Arc::new(AtomicBool::new(false)),
        );
        let (h, s, handler) = (hits.clone(), stop.clone(), Arc::new(handler));
        std::thread::spawn(move || {
            while !s.load(Ordering::SeqCst) {
                let Ok((conn, _)) = listener.accept() else {
                    std::thread::sleep(Duration::from_millis(5));
                    continue;
                };
                let (h, s, handler) = (h.clone(), s.clone(), handler.clone());
                std::thread::spawn(move || serve_one(conn, &h, &s, &*handler));
            }
        });
        Self { base, hits, stop }
    }

    fn ok(body: &str) -> Self {
        let body = body.to_owned();
        Self::start(move |_| Reply::Respond(200, body.clone()))
    }

    fn hits(&self) -> usize {
        self.hits.load(Ordering::SeqCst)
    }
}

impl Drop for Mock {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
    }
}

fn serve_one(
    mut conn: std::net::TcpStream,
    hits: &AtomicUsize,
    stop: &AtomicBool,
    handler: &dyn Fn(&str) -> Reply,
) {
    conn.set_nonblocking(false).unwrap();
    let mut raw = Vec::new();
    let mut buf = [0u8; 1024];
    let head_end = loop {
        if let Some(i) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            break i + 4;
        }
        match conn.read(&mut buf) {
            Ok(0) | Err(_) => return,
            Ok(n) => raw.extend_from_slice(&buf[..n]),
        }
    };
    hits.fetch_add(1, Ordering::SeqCst);
    let head = String::from_utf8_lossy(&raw[..head_end]).into_owned();
    // Read the whole request: closing with unread bytes makes Windows reset the connection and
    // discard the reply, which a loaded client then sees as a failed read.
    let body_len = head
        .lines()
        .find_map(|l| {
            l.to_ascii_lowercase()
                .strip_prefix("content-length:")?
                .trim()
                .parse()
                .ok()
        })
        .unwrap_or(0usize);
    while raw.len() < head_end + body_len {
        match conn.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => raw.extend_from_slice(&buf[..n]),
        }
    }
    match handler(head.lines().next().unwrap_or("")) {
        Reply::Respond(code, body) => {
            let _ = write!(
                conn,
                "HTTP/1.1 {code} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
        }
        Reply::Stall => {
            while !stop.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    }
}

const GOOD: &str = r#"{"model":"m1","choices":[{"message":{"role":"assistant","content":"hi"}}]}"#;
const SECRET_BODY: &str = "SECRETBODY-do-not-echo";

fn target(base: &str) -> Target {
    Target {
        provider: "ollama".into(),
        base_url: base.into(),
        key: None,
    }
}

fn fast() -> ProbeConfig {
    ProbeConfig {
        timeout: Duration::from_millis(400),
        retry_timeout: Duration::from_millis(3000),
        ..ProbeConfig::default()
    }
}

fn probe_one(mock: &Mock, model: &str) -> ModelEntry {
    let t = target(&mock.base);
    let jobs = [Job {
        target: &t,
        model: model.into(),
    }];
    let mut out = probe_all(&jobs, &fast(), &CancelFlag::new(), 1000).unwrap();
    out.remove(0).entry
}

// ---- filtering, normalisation, discovery -------------------------------------------------

#[test]
fn every_non_chat_word_filters_a_model_out() {
    assert_eq!(NON_CHAT_WORDS.len(), 15);
    for word in NON_CHAT_WORDS {
        assert!(!is_chat_model(&format!("vendor/x-{word}-v1")), "{word}");
        assert!(
            !is_chat_model(&format!("VENDOR/{}", word.to_uppercase())),
            "{word}"
        );
    }
    assert!(is_chat_model("meta/llama-3.1-70b-instruct"));
}

// ---- state machine and constants ---------------------------------------------------------

#[test]
fn only_the_documented_transitions_are_legal() {
    use State::*;
    let all = [
        Discovered,
        PendingVerification,
        Probing,
        Verified,
        Slow,
        Degraded,
        Unavailable,
        Expired,
    ];
    let legal = [
        (Discovered, PendingVerification),
        (PendingVerification, Probing),
        (Probing, Verified),
        (Probing, Slow),
        (Slow, Expired),
        (Slow, PendingVerification),
        (Probing, Degraded),
        (Probing, Unavailable),
        (Probing, PendingVerification),
        (Verified, Expired),
        (Degraded, Expired),
        (Unavailable, Expired),
        (Degraded, PendingVerification),
        (Unavailable, PendingVerification),
        (Expired, PendingVerification),
    ];
    for from in all {
        for to in all {
            let got = transition(from, to);
            if legal.contains(&(from, to)) {
                assert_eq!(got, Ok(to), "{from:?}->{to:?}");
            } else {
                assert_eq!(got, Err(IllegalTransition { from, to }), "{from:?}->{to:?}");
            }
        }
    }
}

#[test]
fn defaults_are_five_seconds_and_six_workers() {
    assert_eq!(PROBE_TIMEOUT, Duration::from_secs(5));
    let cfg = ProbeConfig::default();
    assert_eq!((cfg.timeout, cfg.max_workers), (PROBE_TIMEOUT, 6));
}

#[test]
fn capabilities_start_unknown() {
    let caps = Capabilities::default();
    assert_eq!(caps.chat, Cap::Unknown);
    assert_eq!(caps.context_window, None);
}

// ---- semantic validation -----------------------------------------------------------------

#[test]
fn semantic_validation_table() {
    let cases = [
        (GOOD, true),
        (r#"{"choices":[{"delta":{"content":"x"}}]}"#, true),
        (
            r#"{"model":"m1-2024-08-06","choices":[{"message":{"content":"x"}}]}"#,
            true,
        ),
        (r#"{"error":{"message":"quota"}}"#, false),
        (r#"{"status":"error","message":"nope"}"#, false),
        (r#"{"status":500,"message":"nope"}"#, false),
        (r#"{"choices":[]}"#, false),
        (r#"{"choices":[{"message":{"role":"assistant"}}]}"#, false),
        (r#"{"id":"x"}"#, false),
        (r#"[1,2]"#, false),
        (
            r#"{"model":"totally-other","choices":[{"message":{"content":"x"}}]}"#,
            false,
        ),
    ];
    for (body, ok) in cases {
        let value: serde_json::Value = serde_json::from_str(body).unwrap();
        assert_eq!(validate_reply(&value, "m1", false).is_ok(), ok, "{body}");
    }
}

// ---- probe engine against mock servers ---------------------------------------------------

#[test]
fn valid_completion_is_verified_with_timing() {
    let e = probe_one(&Mock::ok(GOOD), "m1");
    assert_eq!(e.state, State::Verified);
    assert_eq!(e.verdict, Some(Verdict::Verified));
    assert_eq!((e.verified_at, e.caps.chat), (Some(1000), Cap::Verified));
    assert!(e.latency_ms.is_some() && e.ttfb_ms.is_some());
}

#[test]
fn disguised_errors_and_malformed_bodies_are_not_verified() {
    for body in [
        r#"{"error":{"message":"SECRETBODY-do-not-echo"}}"#,
        r#"{"status":"error","message":"SECRETBODY-do-not-echo"}"#,
        "<html>SECRETBODY-do-not-echo</html>",
        r#"{"choices":[]}"#,
    ] {
        let e = probe_one(&Mock::ok(body), "m1");
        assert_eq!(e.state, State::Unavailable, "{body}");
        assert!(matches!(e.verdict, Some(Verdict::Malformed(_))), "{body}");
        assert!(e.caps.chat != Cap::Verified);
        let dump = serde_json::to_string(&e).unwrap();
        assert!(!dump.contains(SECRET_BODY), "body echoed: {dump}");
    }
}

fn status_mock(code: u16, body: &str) -> Mock {
    let body = body.to_owned();
    Mock::start(move |_| Reply::Respond(code, body.clone()))
}

#[test]
fn status_codes_are_classified_without_echoing_bodies() {
    let cases = [
        (410, Verdict::ModelRetired),
        (404, Verdict::ModelUnentitled),
        (401, Verdict::AuthRejected),
        (403, Verdict::ModelUnentitled),
        (402, Verdict::BillingRequired),
        (400, Verdict::Malformed("HTTP 400".into())),
        (422, Verdict::Malformed("HTTP 422".into())),
        (429, Verdict::Degraded("HTTP 429".into())),
        (503, Verdict::Degraded("HTTP 503".into())),
    ];
    for (code, want) in cases {
        let e = probe_one(&status_mock(code, SECRET_BODY), "m1");
        assert_eq!(e.verdict.as_ref(), Some(&want), "{code}");
        let dump = serde_json::to_string(&e).unwrap();
        assert!(!dump.contains(SECRET_BODY), "{code}: {dump}");
    }
    let degraded = probe_one(&status_mock(500, ""), "m1");
    assert_eq!(degraded.state, State::Degraded);
}

#[test]
fn a_400_or_422_is_unentitled_only_when_the_body_names_an_unsupported_model_or_parameter() {
    for (code, api) in [
        (400, "unsupported_model"),
        (422, "unsupported_parameter"),
        (400, "unsupported_value"),
    ] {
        let body = format!(r#"{{"error":{{"code":"{api}","message":"{SECRET_BODY}"}}}}"#);
        let e = probe_one(&status_mock(code, &body), "m1");
        assert_eq!(e.verdict, Some(Verdict::ModelUnentitled), "{code} {api}");
        assert!(!serde_json::to_string(&e).unwrap().contains(SECRET_BODY));
    }
}

#[test]
fn a_403_refuses_only_the_probed_model_whatever_its_body() {
    for (api, want) in [
        ("model_not_available", Verdict::ModelUnentitled),
        ("model_not_entitled", Verdict::ModelUnentitled),
        ("no_model_access", Verdict::ModelUnentitled),
        ("model_not_found", Verdict::ModelUnentitled),
        ("invalid_api_key", Verdict::ModelUnentitled),
    ] {
        let body = format!(r#"{{"error":{{"code":"{api}","message":"{SECRET_BODY}"}}}}"#);
        let e = probe_one(&status_mock(403, &body), "m1");
        assert_eq!(e.verdict.as_ref(), Some(&want), "403 {api}");
        assert!(!serde_json::to_string(&e).unwrap().contains(SECRET_BODY));
    }
    let plain = probe_one(&status_mock(403, SECRET_BODY), "m1");
    assert_eq!(plain.verdict, Some(Verdict::ModelUnentitled));
    let unauthorized = probe_one(&status_mock(401, SECRET_BODY), "m1");
    assert_eq!(unauthorized.verdict, Some(Verdict::AuthRejected));
}

#[test]
fn auth_and_billing_verdicts_have_their_own_fixed_codes() {
    use super::scan::code;
    assert_eq!(code(&Verdict::AuthRejected), "AuthRejected");
    assert_eq!(code(&Verdict::BillingRequired), "BillingRequired");
    assert_eq!(code(&Verdict::Slow), "Slow");
}

#[test]
fn a_reply_after_the_fast_timeout_is_slow_not_verified_and_accepts_reasoning_content() {
    let body =
        r#"{"model":"m1","choices":[{"message":{"content":null,"reasoning_content":"thinking"}}]}"#;
    let mock = Mock::start(move |_| {
        std::thread::sleep(Duration::from_millis(800));
        Reply::Respond(200, body.into())
    });
    let e = probe_one(&mock, "m1");
    assert_eq!(e.verdict, Some(Verdict::Slow));
    assert_eq!((e.state, e.caps.chat), (State::Slow, Cap::Verified));
    assert!(e.latency_ms.unwrap() >= 400, "{:?}", e.latency_ms);
    assert_eq!(mock.hits(), 2, "one fast try, one retry");
}

#[test]
fn reasoning_content_is_not_accepted_on_the_fast_pass() {
    let body = r#"{"choices":[{"message":{"content":null,"reasoning_content":"x"}}]}"#;
    // A generous fast-pass limit: a loaded machine must not turn the fast pass into a retry.
    let cfg = ProbeConfig {
        timeout: Duration::from_secs(30),
        ..fast()
    };
    let mock = Mock::ok(body);
    let t = target(&mock.base);
    let jobs = [Job {
        target: &t,
        model: "m1".into(),
    }];
    let e = probe_all(&jobs, &cfg, &CancelFlag::new(), 1000)
        .unwrap()
        .remove(0)
        .entry;
    assert!(
        matches!(e.verdict, Some(Verdict::Malformed(_))),
        "{:?}",
        e.verdict
    );
}

#[test]
fn a_rejected_probe_is_not_retried() {
    for code in [401, 403, 404, 410] {
        let mock = status_mock(code, "{}");
        probe_one(&mock, "m1");
        assert_eq!(mock.hits(), 1, "{code}");
    }
}

fn model_list(n: usize) -> String {
    let items: Vec<String> = (0..n)
        .map(|i| format!(r#"{{"id":"model-{i:02}"}}"#))
        .collect();
    format!(r#"{{"data":[{}]}}"#, items.join(","))
}

fn listing_mock(n: usize, chat: impl Fn() -> Reply + Send + Sync + 'static) -> Mock {
    let list = model_list(n);
    Mock::start(move |line| {
        if line.starts_with("GET") {
            Reply::Respond(200, list.clone())
        } else {
            chat()
        }
    })
}

#[test]
fn the_connect_scan_probes_only_the_active_model_and_lists_the_rest_ready() {
    let mock = listing_mock(40, || Reply::Respond(200, GOOD.into()));
    let agents = Agents::new(5);
    let cfg = ProbeConfig {
        timeout: Duration::from_millis(400),
        ..ProbeConfig::on_demand(Some("model-07"))
    };
    let entries = scan::scan_provider(&agents, &target(&mock.base), &cfg, &CancelFlag::new());
    let entries = entries.unwrap();
    assert_eq!(mock.hits(), 1 + 1, "one listing and one probe");
    assert_eq!(entries.len(), 40);
    assert_eq!(
        entries[0].id, "model-07",
        "the active model is the one probed"
    );
    let unverified = entries
        .iter()
        .filter(|e| scan::entry_code(e) == "Unverified")
        .count();
    assert_eq!(unverified, 39);
}

#[test]
fn a_bad_key_or_unpaid_account_stops_probing_after_the_first_replies() {
    for (code, want) in [
        (401, "AuthRejected"),
        (403, "AuthRejected"),
        (402, "BillingRequired"),
    ] {
        let mock = listing_mock(30, move || Reply::Respond(code, SECRET_BODY.into()));
        let agents = Agents::new(5);
        // A 403 only refuses a model, so the on-demand scan tries three candidates before it
        // rejects the key; a 401 or 402 stops the sweep after the first replies.
        let (cfg, most) = if code == 403 {
            let on_demand = ProbeConfig::on_demand(None);
            (
                ProbeConfig {
                    timeout: fast().timeout,
                    ..on_demand
                },
                1 + 3,
            )
        } else {
            (fast(), 1 + 2)
        };
        let err = scan::scan_provider(&agents, &target(&mock.base), &cfg, &CancelFlag::new())
            .unwrap_err()
            .to_string();
        assert!(
            err.contains(want) && !err.contains(SECRET_BODY),
            "{code}: {err}"
        );
        assert!(mock.hits() <= most, "{code}: {} requests", mock.hits());
    }
}

#[test]
fn all_probes_timing_out_still_returns_the_discovered_models_as_degraded() {
    let mock = listing_mock(3, || Reply::Stall);
    let cfg = ProbeConfig {
        retry_timeout: Duration::from_millis(300),
        ..fast()
    };
    let entries = scan::scan_provider(
        &Agents::new(5),
        &target(&mock.base),
        &cfg,
        &CancelFlag::new(),
    )
    .unwrap();
    assert_eq!(entries.len(), 3);
    assert!(entries
        .iter()
        .all(|e| e.verdict == Some(Verdict::Degraded("Timeout".into()))));
}

#[test]
fn candidates_rank_preferred_then_markers_then_the_rest() {
    let ids: Vec<String> = [
        "alpha",
        "beta-pro",
        "gamma",
        "delta-code",
        "used-one",
        "zeta",
    ]
    .map(String::from)
    .into();
    let preferred = vec!["used-one".to_owned()];
    assert_eq!(
        scan::rank_models(ids, &preferred),
        [
            "used-one",
            "beta-pro",
            "delta-code",
            "alpha",
            "gamma",
            "zeta"
        ]
    );
}

#[test]
fn a_404_with_a_model_not_found_code_is_retired() {
    let body = r#"{"error":{"code":"model_not_found","message":"SECRETBODY-do-not-echo"}}"#;
    let e = probe_one(&status_mock(404, body), "m1");
    assert_eq!(e.verdict, Some(Verdict::ModelRetired));
    assert_eq!(e.state, State::Unavailable);
}

#[test]
fn a_stalled_endpoint_is_cut_off_by_the_timeout() {
    let mock = Mock::start(|_| Reply::Stall);
    let cfg = ProbeConfig {
        retry_timeout: Duration::from_millis(600),
        ..fast()
    };
    let start = Instant::now();
    let t = target(&mock.base);
    let job = Job {
        target: &t,
        model: "m1".into(),
    };
    let e = probe_all(&[job], &cfg, &CancelFlag::new(), 1000)
        .unwrap()
        .remove(0)
        .entry;
    assert_eq!(mock.hits(), 2, "the retry also timed out");
    assert!(
        start.elapsed() < Duration::from_secs(3),
        "{:?}",
        start.elapsed()
    );
    assert_eq!(e.state, State::Degraded);
    assert_eq!(e.verdict, Some(Verdict::Degraded("Timeout".into())));
}

#[test]
fn cancel_during_probing_stops_the_engine() {
    let cancel = CancelFlag::new();
    let flag = cancel.clone();
    let mock = Mock::start(move |_| {
        flag.cancel();
        Reply::Respond(200, GOOD.into())
    });
    let t = target(&mock.base);
    let jobs: Vec<Job> = (0..20)
        .map(|i| Job {
            target: &t,
            model: format!("m{i}"),
        })
        .collect();
    let cfg = ProbeConfig {
        max_workers: 1,
        ..fast()
    };
    let start = Instant::now();
    let result = probe_all(&jobs, &cfg, &cancel, 1);
    assert!(matches!(result, Err(AppError::Cancelled)));
    assert!(start.elapsed() < Duration::from_secs(2));
    assert!(mock.hits() < 20, "{}", mock.hits());
}

#[test]
fn budget_and_per_provider_limit_are_respected() {
    let now = Arc::new(AtomicUsize::new(0));
    let peak = Arc::new(AtomicUsize::new(0));
    let (n, p) = (now.clone(), peak.clone());
    let mock = Mock::start(move |_| {
        let cur = n.fetch_add(1, Ordering::SeqCst) + 1;
        p.fetch_max(cur, Ordering::SeqCst);
        std::thread::sleep(Duration::from_millis(80));
        n.fetch_sub(1, Ordering::SeqCst);
        Reply::Respond(200, GOOD.into())
    });
    let t = target(&mock.base);
    let jobs: Vec<Job> = (0..6)
        .map(|_| Job {
            target: &t,
            model: "m1".into(),
        })
        .collect();
    let cfg = ProbeConfig {
        per_provider: 2,
        budget: 4,
        // A probe that timed out under load would earn its one retry and count as an extra hit.
        timeout: Duration::from_secs(10),
        ..fast()
    };
    let out = probe_all(&jobs, &cfg, &CancelFlag::new(), 1).unwrap();
    assert_eq!(mock.hits(), 4, "budget");
    assert!(peak.load(Ordering::SeqCst) <= 2, "per-provider limit");
    let pending = out
        .iter()
        .filter(|m| m.entry.state == State::PendingVerification)
        .count();
    assert_eq!((out.len(), pending), (6, 2));
}

// ---- cache -------------------------------------------------------------------------------

fn tmp(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("athena-catalog-{}-{label}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// A home no other test or test process can share: pid, a per-process counter and the clock.
/// Removed on drop.
struct TempHome(PathBuf);

impl TempHome {
    fn new(label: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let n = NEXT.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "athena-catalog-{}-{n}-{nanos}-{label}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for TempHome {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn temp_homes_are_unique_even_for_one_label_and_vanish_on_drop() {
    let (a, b) = (TempHome::new("same"), TempHome::new("same"));
    assert_ne!(a.0, b.0);
    let path = a.0.clone();
    assert!(path.is_dir());
    drop(a);
    assert!(!path.exists());
}

fn cache_key(url: &str, cred: &str) -> CacheKey {
    let fp = FingerprintKey::from_material(&[3u8; 32]);
    CacheKey::with_fingerprint(&fp, "openai", url, Some(cred), "v1")
}

fn key(cred: &str) -> CacheKey {
    cache_key("https://api.openai.com/v1", cred)
}

fn verified(id: &str) -> ModelEntry {
    ModelEntry::discovered(id)
        .begin_probe()
        .finish(Verdict::Verified, 500, 10, 20)
}

#[test]
fn a_different_credential_endpoint_or_schema_is_a_miss() {
    let cache = Cache::default().put(key("sk-one"), vec![verified("m")], 100);
    assert!(matches!(cache.lookup(&key("sk-one"), 101, false), Lookup::Fresh(m) if m.len() == 1));
    assert!(matches!(
        cache.lookup(&key("sk-two"), 101, false),
        Lookup::Miss
    ));
    let other_url = cache_key("https://other.test/v1", "sk-one");
    assert!(matches!(cache.lookup(&other_url, 101, false), Lookup::Miss));
    let mut old = key("sk-one");
    old.schema = SCHEMA_VERSION + 1;
    assert!(matches!(cache.lookup(&old, 101, false), Lookup::Miss));
}

#[test]
fn expired_entries_are_reported_expired_and_refresh_bypasses_the_cache() {
    let cache = Cache::default().put(key("sk-one"), vec![verified("m")], 100);
    let ttl = ttl_secs("openai");
    assert!(matches!(
        cache.lookup(&key("sk-one"), 100 + ttl - 1, false),
        Lookup::Fresh(_)
    ));
    match cache.lookup(&key("sk-one"), 100 + ttl, false) {
        Lookup::Expired(models) => assert_eq!(models[0].state, State::Expired),
        _ => panic!("expected Expired"),
    }
    assert!(matches!(
        cache.lookup(&key("sk-one"), 101, true),
        Lookup::Miss
    ));
}

#[test]
fn save_then_load_round_trips() {
    let dir = tmp("roundtrip");
    let path = cache_path(&dir);
    Cache::default()
        .put(key("sk-one"), vec![verified("m")], 100)
        .save(&path)
        .unwrap();
    let loaded = Cache::load(&path);
    assert!(matches!(
        loaded.lookup(&key("sk-one"), 101, false),
        Lookup::Fresh(_)
    ));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn corrupt_truncated_and_wrong_schema_files_are_ignored() {
    let dir = tmp("corrupt");
    let path = cache_path(&dir);
    let good = {
        Cache::default()
            .put(key("sk-one"), vec![verified("m")], 100)
            .save(&path)
            .unwrap();
        std::fs::read_to_string(&path).unwrap()
    };
    let wrong = good.replacen(&format!("\"schema\":{SCHEMA_VERSION}"), "\"schema\":99", 1);
    assert_ne!(wrong, good);
    for bad in [
        "not json at all".to_owned(),
        good[..good.len() / 2].to_owned(),
        wrong,
        String::new(),
    ] {
        std::fs::write(&path, &bad).unwrap();
        let loaded = Cache::load(&path);
        assert!(
            matches!(loaded.lookup(&key("sk-one"), 101, false), Lookup::Miss),
            "{bad}"
        );
        // and the cache can be rebuilt over the bad file
        loaded
            .put(key("sk-one"), vec![verified("m")], 100)
            .save(&path)
            .unwrap();
        assert!(matches!(
            Cache::load(&path).lookup(&key("sk-one"), 101, false),
            Lookup::Fresh(_)
        ));
    }
    assert!(matches!(
        Cache::load(&dir.join("absent.json")).lookup(&key("x"), 1, false),
        Lookup::Miss
    ));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_failing_rename_leaves_the_old_file_intact_and_no_temp_file() {
    let dir = tmp("atomic");
    let path = cache_path(&dir);
    std::fs::write(&path, "OLD-CONTENT").unwrap();
    let cache = Cache::default().put(key("sk-one"), vec![verified("m")], 100);
    let fail = |_: &std::path::Path, _: &std::path::Path| Err(std::io::Error::other("boom"));
    assert!(cache.save_with(&path, &fail).is_err());
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "OLD-CONTENT");
    let names: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(names.len(), 1, "{names:?}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn the_cache_file_holds_no_key_header_or_body() {
    let dir = tmp("secrets");
    let path = cache_path(&dir);
    let fake = "sk-FAKEKEY-1234567890abcdef";
    let failed = ModelEntry::discovered("m2").begin_probe().finish(
        Verdict::Malformed("HTTP 200 bad body".into()),
        5,
        1,
        2,
    );
    Cache::default()
        .put(key(fake), vec![verified("m1"), failed], 100)
        .save(&path)
        .unwrap();
    let text = std::fs::read_to_string(&path).unwrap().to_lowercase();
    for banned in [
        fake.to_lowercase().as_str(),
        "authorization",
        "bearer",
        "x-api-key",
        SECRET_BODY.to_lowercase().as_str(),
    ] {
        assert!(!text.contains(banned), "{banned} found in cache file");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

// ---- chunk 5: explicit fingerprint keys, purge, codes and tags ---------------------------

#[test]
fn cache_keys_from_equal_material_agree_and_differ_per_secret_and_material() {
    use crate::scanner::FingerprintKey;
    let (a, b) = (
        FingerprintKey::from_material(&[7u8; 32]),
        FingerprintKey::from_material(&[7u8; 32]),
    );
    let other = FingerprintKey::from_material(&[8u8; 32]);
    let key =
        |fp: &FingerprintKey, k| CacheKey::with_fingerprint(fp, "ollama", "http://x/v1", k, "1");
    assert_eq!(key(&a, Some("sk-1")), key(&b, Some("sk-1")));
    assert_ne!(key(&a, Some("sk-1")), key(&a, Some("sk-2")));
    assert_ne!(key(&a, Some("sk-1")), key(&other, Some("sk-1")));
    assert_eq!(key(&a, None).credential, "none");
}

#[test]
fn purging_a_credential_drops_only_its_entries() {
    use crate::scanner::FingerprintKey;
    let fp = FingerprintKey::from_material(&[7u8; 32]);
    let k1 = CacheKey::with_fingerprint(&fp, "ollama", "http://x/v1", Some("sk-1"), "1");
    let k2 = CacheKey::with_fingerprint(&fp, "groq", "http://y/v1", Some("sk-2"), "1");
    let id1 = k1.credential.clone();
    let cache = Cache::default()
        .put(k1.clone(), vec![ModelEntry::discovered("m")], 1)
        .put(k2.clone(), vec![ModelEntry::discovered("n")], 1)
        .purge_credential(&id1);
    assert!(matches!(cache.lookup(&k1, 2, false), Lookup::Miss));
    assert!(matches!(cache.lookup(&k2, 2, false), Lookup::Fresh(_)));
}

#[test]
fn codes_are_fixed_strings_and_tags_show_only_verified_capabilities() {
    use super::scan::{code, tags};
    assert_eq!(code(&Verdict::ModelRetired), "ModelRetired");
    assert_eq!(code(&Verdict::ModelUnentitled), "ModelUnentitled");
    assert_eq!(code(&Verdict::Degraded("Timeout".into())), "Timeout");
    assert_eq!(
        code(&Verdict::Degraded("HTTP 429 SECRET".into())),
        "Degraded"
    );
    assert_eq!(code(&Verdict::Malformed("NotChat".into())), "NotChat");
    assert_eq!(code(&Verdict::Malformed("SECRET body".into())), "Malformed");
    let caps = Capabilities {
        chat: Cap::Verified,
        coding: Cap::Advertised,
        vision: Cap::Verified,
        ..Capabilities::default()
    };
    assert_eq!(tags(&caps), "[chat] [image]");
}

// ---- refresh is a cheap listing; verdicts are merged, not overwritten ---------------------

const NEMOTRON: &str = "nvidia/nemotron-3-ultra-550b-a55b";

#[test]
fn nemotron_ultra_is_a_chat_model_and_guard_style_ids_are_not() {
    assert!(is_chat_model(NEMOTRON));
    for id in [
        "nvidia/nemoguard-8b",
        "nv-rerankqa-1b",
        "nvidia/llama-guard-4",
    ] {
        assert!(!is_chat_model(id), "{id}");
    }
}

fn chat_requests(mock: &Mock) -> usize {
    mock.hits().saturating_sub(1)
}

fn verified_entry(id: &str, latency_ms: u64) -> ModelEntry {
    ModelEntry::discovered(id).begin_probe().finish(
        Verdict::Verified,
        scan::now_unix(),
        latency_ms,
        0,
    )
}

fn seed(home: &std::path::Path, t: &Target, models: Vec<ModelEntry>) {
    scan::store(home, scan::cache_key(&scan::fp_key(home), t), models).unwrap();
}

fn cached_models(home: &std::path::Path, t: &Target) -> Vec<ModelEntry> {
    let key = scan::cache_key(&scan::fp_key(home), t);
    match Cache::load(&cache_path(home)).lookup(&key, scan::now_unix(), false) {
        Lookup::Fresh(m) | Lookup::Expired(m) => m,
        Lookup::Miss => Vec::new(),
    }
}

#[test]
fn a_thirty_model_refresh_sends_one_chat_probe_and_caches_every_model_as_selectable() {
    let home = tmp("refresh30");
    let echoed = GOOD.replace("m1", "model-00");
    let mock = listing_mock(30, move || Reply::Respond(200, echoed.clone()));
    let t = target(&mock.base);
    let started = Instant::now();
    let counts = scan::refresh_target(
        &Agents::new(5),
        &home,
        &t,
        &ProbeConfig::on_demand(None),
        &CancelFlag::new(),
    );
    let took = started.elapsed();
    assert_eq!(counts.unwrap(), (1, 29, false));
    assert_eq!(chat_requests(&mock), 1, "one credential-checking probe");
    let models = cached_models(&home, &t);
    assert_eq!(models.len(), 30);
    let pending = models
        .iter()
        .filter(|m| m.state == State::PendingVerification && m.verdict.is_none());
    assert_eq!(pending.count(), 29);
    assert!(took < Duration::from_secs(1), "refresh took {took:?}");
    println!("refresh of 30 models took {took:?}");
}

#[test]
fn a_refresh_does_not_downgrade_a_verified_model_and_drops_vanished_ones() {
    let home = tmp("merge");
    let mock = listing_mock(3, || Reply::Respond(500, "x".into()));
    let t = target(&mock.base);
    let before = verified_entry("model-01", 420);
    seed(&home, &t, vec![before.clone(), verified_entry("gone", 9)]);
    let counts = scan::refresh_target(
        &Agents::new(5),
        &home,
        &t,
        &ProbeConfig::on_demand(None),
        &CancelFlag::new(),
    );
    assert_eq!(counts.unwrap(), (1, 2, false));
    let models = cached_models(&home, &t);
    let kept = models.iter().find(|m| m.id == "model-01").unwrap();
    assert_eq!(kept, &before);
    assert!(models.iter().all(|m| m.id != "gone"));
    assert_eq!(models.len(), 3);
}

#[test]
fn a_chat_turn_records_verified_latency_and_leaves_other_entries_alone() {
    let home = tmp("telemetry");
    let t = target("http://127.0.0.1:9/v1");
    let pending = ModelEntry::discovered("b").advance(State::PendingVerification);
    seed(&home, &t, vec![pending.clone(), verified_entry("a", 7)]);
    let id = ("ollama", "http://127.0.0.1:9/v1", None);
    let turn = scan::chat_recorded(&home, id, "a", &mut |_| Ok(()), |relay| {
        relay("hi")?;
        Ok(crate::provider::ChatTurn::default())
    });
    assert!(turn.is_ok());
    let models = cached_models(&home, &t);
    let a = models.iter().find(|m| m.id == "a").unwrap();
    assert_eq!(a.state, State::Verified);
    assert!(a.latency_ms.is_some() && a.latency_ms != Some(7));
    assert_eq!(models.iter().find(|m| m.id == "b"), Some(&pending));
}

fn failing_turn(
    home: &std::path::Path,
    t: &Target,
    e: crate::provider::ProviderError,
) -> &'static str {
    let id = ("ollama", "http://127.0.0.1:9/v1", None);
    let r = scan::chat_recorded(home, id, "a", &mut |_| Ok(()), |_| Err(e.into()));
    assert!(r.is_err(), "the turn's error is passed on");
    scan::entry_code(&cached_models(home, t)[0])
}

fn provider_error(status: u16, retired: bool, unsupported: bool) -> crate::provider::ProviderError {
    crate::provider::ProviderError::new(crate::provider::ErrorKind::ModelRetired, "x")
        .with_status(status, retired)
        .with_unsupported_hint(unsupported)
}

#[test]
fn a_chat_turn_records_only_a_retired_model_and_no_other_failure() {
    let home = tmp("telemetry-fail");
    let t = target("http://127.0.0.1:9/v1");
    seed(&home, &t, vec![verified_entry("a", 7)]);
    for (status, retired, unsupported) in [
        (429, false, false),
        (401, false, false),
        (402, false, false),
        (404, false, false),
        (400, false, true),
        (422, false, true),
        (500, false, false),
    ] {
        let e = provider_error(status, retired, unsupported);
        assert_eq!(failing_turn(&home, &t, e), "Verified", "{status}");
    }
    assert_eq!(
        failing_turn(&home, &t, provider_error(404, true, false)),
        "ModelRetired"
    );
    seed(&home, &t, vec![verified_entry("a", 7)]);
    assert_eq!(
        failing_turn(&home, &t, provider_error(410, false, false)),
        "ModelRetired"
    );
}

fn forbidden(kind: crate::provider::ErrorKind, retired: bool) -> crate::provider::ProviderError {
    crate::provider::ProviderError::new(kind, "x").with_status(403, retired)
}

#[test]
fn a_403_chat_turn_records_that_model_unentitled_and_a_401_records_nothing() {
    use crate::provider::ErrorKind::{AuthRejected, ModelUnentitled};
    let home = tmp("telemetry-403");
    let t = target("http://127.0.0.1:9/v1");
    seed(&home, &t, vec![verified_entry("a", 7)]);
    // A 401 says nothing about the model: it stays usable.
    assert_eq!(
        failing_turn(&home, &t, provider_error(401, false, false)),
        "Verified"
    );
    // Any 403 of a chat turn refuses that model only.
    assert_eq!(
        failing_turn(&home, &t, forbidden(AuthRejected, false)),
        "ModelUnentitled"
    );
    seed(
        &home,
        &t,
        vec![verified_entry("a", 7), verified_entry("b", 7)],
    );
    assert_eq!(
        failing_turn(&home, &t, forbidden(ModelUnentitled, false)),
        "ModelUnentitled"
    );
    let b = &cached_models(&home, &t)[1];
    assert_eq!(b.verdict, Some(Verdict::Verified), "other models untouched");
    assert_eq!(
        failing_turn(&home, &t, forbidden(ModelUnentitled, false)),
        "ModelUnentitled"
    );
    let a = &cached_models(&home, &t)[0];
    assert_eq!(a.state, State::Unavailable);
}

#[test]
fn a_reply_naming_another_model_is_not_recorded_as_verified() {
    let home = tmp("telemetry-other");
    let t = target("http://127.0.0.1:9/v1");
    let pending = ModelEntry::discovered("m1").advance(State::PendingVerification);
    seed(&home, &t, vec![pending.clone()]);
    let id = ("ollama", "http://127.0.0.1:9/v1", None);
    let turn = |model: &str| crate::provider::ChatTurn {
        model: Some(model.into()),
        ..Default::default()
    };
    let r = scan::chat_recorded(&home, id, "m1", &mut |_| Ok(()), |_| Ok(turn("zzz-9")));
    assert!(r.is_ok());
    assert_eq!(cached_models(&home, &t), vec![pending]);
    let r = scan::chat_recorded(&home, id, "m1", &mut |_| Ok(()), |_| Ok(turn("m1-2024")));
    assert!(r.is_ok());
    assert_eq!(scan::entry_code(&cached_models(&home, &t)[0]), "Verified");
}

#[test]
fn recording_never_overwrites_a_cache_it_cannot_read() {
    let home = tmp("record-corrupt");
    let t = target("http://127.0.0.1:9/v1");
    let id = ("ollama", "http://127.0.0.1:9/v1", None);
    let good = r#"{"schema":2,"entries":[]}"#;
    for bad in ["not json", good, ""] {
        std::fs::write(cache_path(&home), bad).unwrap();
        let r = scan::chat_recorded(&home, id, "a", &mut |_| Ok(()), |_| Ok(Default::default()));
        assert!(r.is_ok());
        assert_eq!(std::fs::read_to_string(cache_path(&home)).unwrap(), bad);
    }
    // a missing cache is not created by a chat turn
    std::fs::remove_file(cache_path(&home)).unwrap();
    let _ = scan::chat_recorded(&home, id, "a", &mut |_| Ok(()), |_| Ok(Default::default()));
    assert!(!cache_path(&home).exists());
    let _ = t;
}

#[test]
fn an_update_that_changes_nothing_is_reported_so_the_file_is_not_rewritten() {
    let k = key("sk-one");
    let cache = Cache::default().put(k.clone(), vec![verified("m")], 100);
    assert!(cache.update_model(&k, verified("absent")).is_none());
    let cache = Cache::default().put(k.clone(), vec![verified("m")], 100);
    assert!(cache.update_model(&key("sk-two"), verified("m")).is_none());
    let cache = Cache::default().put(k.clone(), vec![verified("m")], 100);
    assert!(
        cache.update_model(&k, verified("m")).is_none(),
        "identical entry"
    );
    let cache = Cache::default().put(k.clone(), vec![verified("m")], 100);
    let changed = ModelEntry::discovered("m")
        .begin_probe()
        .finish(Verdict::ModelRetired, 9, 1, 1);
    assert!(cache.update_model(&k, changed).is_some());
}

#[test]
fn a_turn_for_an_unlisted_model_leaves_the_cache_file_untouched() {
    let home = tmp("record-unlisted");
    let t = target("http://127.0.0.1:9/v1");
    seed(&home, &t, vec![verified_entry("a", 7)]);
    let before = std::fs::metadata(cache_path(&home))
        .unwrap()
        .modified()
        .unwrap();
    std::thread::sleep(Duration::from_millis(20));
    let id = ("ollama", "http://127.0.0.1:9/v1", None);
    let _ = scan::chat_recorded(&home, id, "other", &mut |_| Ok(()), |_| {
        Ok(Default::default())
    });
    let after = std::fs::metadata(cache_path(&home))
        .unwrap()
        .modified()
        .unwrap();
    assert_eq!(before, after);
}

#[test]
fn concurrent_saves_in_one_process_all_succeed_and_leave_a_parseable_file() {
    let dir = TempHome::new("concurrent");
    let path = cache_path(&dir.0);
    let handles: Vec<_> = (0..8)
        .map(|_| {
            let path = path.clone();
            std::thread::spawn(move || {
                (0..20).all(|_| {
                    Cache::default()
                        .put(key("sk-one"), vec![verified("m")], 100)
                        .save(&path)
                        .is_ok()
                })
            })
        })
        .collect();
    for h in handles {
        assert!(h.join().unwrap(), "a concurrent save failed");
    }
    assert!(matches!(
        Cache::load(&path).lookup(&key("sk-one"), 101, false),
        Lookup::Fresh(_)
    ));
}

#[test]
fn an_expired_verdict_is_reset_to_ready_while_the_listing_stays_fresh() {
    let home = tmp("stale");
    let mock = listing_mock(31, || Reply::Respond(500, "x".into()));
    let t = target(&mock.base);
    let old = ttl_secs("ollama") * 2;
    // Two verdicts past their TTL, as in a real cache; the other 29 models were never probed.
    let stale = |id: &str| {
        ModelEntry::discovered(id).begin_probe().finish(
            Verdict::Verified,
            scan::now_unix() - old,
            1,
            1,
        )
    };
    seed(&home, &t, vec![stale("model-01"), stale("model-02")]);
    scan::refresh_target(
        &Agents::new(5),
        &home,
        &t,
        &ProbeConfig::on_demand(None),
        &CancelFlag::new(),
    )
    .unwrap();
    let key = scan::cache_key(&scan::fp_key(&home), &t);
    let lookup = Cache::load(&cache_path(&home)).lookup(&key, scan::now_unix(), false);
    let Lookup::Fresh(models) = lookup else {
        panic!("the listing is fresh after a refresh: {lookup:?}");
    };
    assert_eq!(models.len(), 31, "every listed model stays visible");
    assert!(
        models
            .iter()
            .filter(|m| m.id != "model-00")
            .all(|m| m.verdict.is_none() && m.state == State::PendingVerification),
        "expired verdicts fall back to ready, they do not hide the list"
    );
}

#[test]
fn a_corrupt_cache_is_left_byte_identical_by_store_purge_and_record() {
    let home = tmp("strict-writes");
    let t = target("http://127.0.0.1:9/v1");
    let good_shape_wrong_schema = r#"{"schema":2,"entries":[]}"#;
    for bad in ["not json", good_shape_wrong_schema, ""] {
        std::fs::write(cache_path(&home), bad).unwrap();
        let k = scan::cache_key(&scan::fp_key(&home), &t);
        assert!(scan::store(&home, k, vec![verified_entry("a", 1)]).is_err());
        assert!(scan::purge(&home, "cred").is_err());
        let recorded = scan::record(&home, &t, "a", Verdict::Verified, 5);
        assert!(recorded.is_err(), "record must report an unusable cache");
        assert_eq!(std::fs::read_to_string(cache_path(&home)).unwrap(), bad);
    }
}

#[test]
fn a_missing_cache_is_treated_as_empty_by_store_and_purge() {
    let home = tmp("strict-missing");
    let t = target("http://127.0.0.1:9/v1");
    scan::purge(&home, "cred").unwrap();
    assert!(!cache_path(&home).exists());
    seed(&home, &t, vec![verified_entry("a", 1)]);
    assert_eq!(cached_models(&home, &t).len(), 1);
}

#[test]
fn concurrent_writers_over_one_home_all_persist() {
    let guard = TempHome::new("locked-writers");
    let home = guard.0.clone();
    let handles: Vec<_> = (0..8)
        .map(|i| {
            let home = home.clone();
            std::thread::spawn(move || {
                let k = key(&format!("sk-writer-{i}"));
                (0..5).all(|_| scan::store(&home, k.clone(), vec![verified("m")]).is_ok())
            })
        })
        .collect();
    for h in handles {
        assert!(h.join().unwrap(), "a locked store failed");
    }
    let cache = Cache::load(&cache_path(&home));
    for i in 0..8 {
        let k = key(&format!("sk-writer-{i}"));
        assert_eq!(cache.models(&k).len(), 1, "writer {i} lost its update");
    }
}

#[test]
fn a_refresh_whose_probe_is_rejected_stores_no_selectable_models() {
    for (code, want) in [
        (401, "AuthRejected"),
        (403, "AuthRejected"),
        (402, "BillingRequired"),
    ] {
        let home = tmp(&format!("refresh-auth-{code}"));
        let mock = listing_mock(5, move || Reply::Respond(code, SECRET_BODY.into()));
        let t = target(&mock.base);
        let result = scan::refresh_target(
            &Agents::new(5),
            &home,
            &t,
            &ProbeConfig::on_demand(None),
            &CancelFlag::new(),
        );
        let err = result.unwrap_err().to_string();
        assert!(err.contains(want), "{code}: {err}");
        assert!(!err.contains(SECRET_BODY), "{err}");
        assert!(cached_models(&home, &t).is_empty(), "{code}: stored a list");
        let probes = if code == 403 { 3 } else { 1 };
        assert_eq!(chat_requests(&mock), probes, "{code}: probes sent");
    }
}

#[test]
fn a_refresh_whose_probe_times_out_stores_the_models_ready_and_flags_it() {
    let home = tmp("refresh-timeout");
    let mock = listing_mock(3, || Reply::Stall);
    let t = target(&mock.base);
    let cfg = ProbeConfig {
        timeout: Duration::from_millis(400),
        retry_timeout: Duration::from_millis(300),
        ..ProbeConfig::on_demand(None)
    };
    let counts = scan::refresh_target(&Agents::new(5), &home, &t, &cfg, &CancelFlag::new());
    assert_eq!(counts.unwrap(), (0, 3, true));
    let models = cached_models(&home, &t);
    assert_eq!(models.len(), 3);
    assert!(models
        .iter()
        .all(|m| m.state == State::PendingVerification && m.verdict.is_none()));
}

#[test]
fn a_refresh_with_no_active_model_probes_one_chat_model_and_stores_the_list() {
    let home = tmp("refresh-one-probe");
    let echoed = GOOD.replace("m1", "model-00");
    let mock = listing_mock(5, move || Reply::Respond(200, echoed.clone()));
    let t = target(&mock.base);
    let counts = scan::refresh_target(
        &Agents::new(5),
        &home,
        &t,
        &ProbeConfig::on_demand(None),
        &CancelFlag::new(),
    );
    assert_eq!(counts.unwrap(), (1, 4, false));
    assert_eq!(chat_requests(&mock), 1, "exactly one probe");
    assert_eq!(cached_models(&home, &t).len(), 5);
}

// ---- per-model refusal -------------------------------------------------------------------

const OK_BODY: &str = r#"{"choices":[{"message":{"role":"assistant","content":"hi"}}]}"#;

/// Chat replies in request order: `codes[n]` answers the n-th chat request (the last repeats).
fn sequenced_mock(models: usize, codes: Vec<u16>) -> Mock {
    let list = model_list(models);
    let seen = AtomicUsize::new(0);
    Mock::start(move |line| {
        if line.starts_with("GET") {
            return Reply::Respond(200, list.clone());
        }
        let n = seen.fetch_add(1, Ordering::SeqCst).min(codes.len() - 1);
        let body = if codes[n] == 200 {
            OK_BODY
        } else {
            SECRET_BODY
        };
        Reply::Respond(codes[n], body.into())
    })
}

fn scan_codes(mock: &Mock) -> Result<Vec<ModelEntry>, crate::error::AppError> {
    let cfg = ProbeConfig {
        timeout: Duration::from_millis(400),
        ..ProbeConfig::on_demand(None)
    };
    scan::scan_provider(
        &Agents::new(5),
        &target(&mock.base),
        &cfg,
        &CancelFlag::new(),
    )
}

#[test]
fn a_403_on_the_top_model_refuses_only_it_and_the_next_model_validates_the_key() {
    let mock = sequenced_mock(10, vec![403, 200]);
    let entries = scan_codes(&mock).unwrap();
    assert_eq!(entries.len(), 10);
    assert_eq!(
        mock.hits(),
        1 + 2,
        "one listing, then stop at the first 200"
    );
    let by = |id: &str| entries.iter().find(|e| e.id == id).unwrap();
    assert_eq!(by("model-00").verdict, Some(Verdict::ModelUnentitled));
    assert_eq!(
        by("model-00").state,
        State::Unavailable,
        "hidden from the picker"
    );
    assert_eq!(by("model-01").verdict, Some(Verdict::Verified));
    let ready = entries
        .iter()
        .filter(|e| scan::entry_code(e) == "Unverified");
    assert_eq!(ready.count(), 8, "unprobed models stay ready");
}

#[test]
fn at_most_three_candidates_are_probed_and_all_refused_rejects_the_provider() {
    let mock = sequenced_mock(10, vec![403]);
    let err = scan_codes(&mock).unwrap_err().to_string();
    assert!(
        err.contains("AuthRejected") && !err.contains(SECRET_BODY),
        "{err}"
    );
    assert_eq!(mock.hits(), 1 + 3);
}

#[test]
fn a_401_rejects_the_provider_after_one_probe() {
    let mock = sequenced_mock(10, vec![401, 200]);
    let err = scan_codes(&mock).unwrap_err().to_string();
    assert!(err.contains("AuthRejected"), "{err}");
    assert_eq!(mock.hits(), 1 + 1);
}

#[test]
fn a_404_on_every_candidate_is_not_a_rejected_key() {
    let mock = sequenced_mock(10, vec![404]);
    let entries = scan_codes(&mock).unwrap();
    let refused = entries
        .iter()
        .filter(|e| e.verdict == Some(Verdict::ModelUnentitled))
        .count();
    assert_eq!(refused, 3);
}

#[test]
fn a_403_on_the_listing_rejects_the_provider() {
    let mock = status_mock(403, SECRET_BODY);
    let err = scan_codes(&mock).unwrap_err().to_string();
    assert!(
        err.contains("AuthRejected") && !err.contains(SECRET_BODY),
        "{err}"
    );
}

#[test]
fn a_cached_model_id_with_control_or_bidi_characters_is_dropped_on_load() {
    let home = TempHome::new("hostile-id");
    let path = cache_path(&home.0);
    let models = ["a\u{1b}[2J", "ok", "b\u{202e}"].map(verified).to_vec();
    Cache::default()
        .put(key("sk-one"), models, 100)
        .save(&path)
        .unwrap();
    let ids: Vec<String> = Cache::load(&path)
        .models(&key("sk-one"))
        .into_iter()
        .map(|m| m.id)
        .collect();
    assert_eq!(ids, ["ok"]);
}
