//! Chunk 5 round trip through the injected-reader loop (bare `athena` refuses without a TTY, and
//! production code has no bypass). Each `boot` rebuilds all state from disk as a new process does.

use std::collections::BTreeMap;
use std::io::Cursor;
use std::path::PathBuf;

use super::mock::{Beh, Mock};
use super::*;
use crate::catalog::cache::{cache_path, Cache};
use crate::catalog::scan;
use crate::catalog::{Cap, Capabilities, ModelEntry, State, Target, Verdict};
use crate::config::Config;

const KEY: &str = "FAKEKEY-chunk5-0123456789";
static MIX: [(&str, Beh); 6] = [
    ("good-model", Beh::Good),
    ("retired-model", Beh::Status(410, "BODYTEXT-gone")),
    ("unentitled-404", Beh::Status(404, "BODYTEXT-missing")),
    ("unentitled-404b", Beh::Status(404, "BODYTEXT-forbidden")),
    ("text-embed-3", Beh::Good),
    ("disguised-model", Beh::Disguised("BODYTEXT-disguised")),
];

struct Temp(PathBuf);

impl Drop for Temp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct Said {
    stdout: String,
    stderr: String,
}

fn boot(dir: &std::path::Path, input: &str) -> Said {
    let home = dir.join("home");
    let home_str = home.to_string_lossy().into_owned();
    let env = move |k: &str| (k == "ATHENA_HOME").then(|| home_str.clone());
    let cli = <Cli as clap::Parser>::try_parse_from(["athena"]).unwrap();
    let (config, paths): (Config, AppPaths) = load_startup(&cli, &env, dir).unwrap();
    crate::auth::tests_policy::any_for_local_ids(&paths);
    let active = initial_model(config.model, &config.providers).unwrap();
    let http = provider::Agents::new(5);
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let settings = Settings {
        root: dir,
        mode: WorkMode::Auto,
        max_turns: 4,
        dir,
        id: "s1",
        prior: Vec::new(),
        cancel: &CancelFlag::new(),
        model: active,
        connect: Some(Connect {
            providers: config.providers,
            paths: &paths,
            http: &http,
            env: &env,
            session_keys: BTreeMap::new(),
            subscription: None,
        }),
    };
    // A fresh broker per boot, as `run()` builds one per process: chat goes through it.
    let mut broker = CredentialBroker::new();
    let (cancel, schemas) = (CancelFlag::new(), tools::schemas());
    run_loop(
        &mut Cursor::new(input.as_bytes().to_vec()),
        &mut out,
        &mut err,
        settings,
        |t, messages, on_delta| {
            broker_chat(
                &mut broker,
                &http,
                (&cancel, &schemas),
                t,
                messages,
                on_delta,
            )
        },
        |_, _| Ok(String::new()),
    )
    .unwrap();
    Said {
        stdout: String::from_utf8(out).unwrap(),
        stderr: String::from_utf8(err).unwrap(),
    }
}

fn file(dir: &std::path::Path, name: &str) -> Vec<u8> {
    std::fs::read(dir.join("home").join(name)).unwrap_or_default()
}

fn chats(mock: &Mock) -> Vec<String> {
    let all = mock.heads();
    all.into_iter()
        .filter(|h| h.contains("\"stream\":true"))
        .collect()
}

#[test]
fn connect_refresh_models_failed_choose_restart_chat_and_delete() {
    let dir = std::env::temp_dir().join(format!("athena-rt-{}", std::process::id()));
    let _guard = Temp(dir.clone());
    let mock = Mock::start(&MIX);
    std::fs::create_dir_all(dir.join("home")).unwrap();
    let seed = format!("[providers.ollama]\nbase_url = \"{}\"\n", mock.base);
    std::fs::write(dir.join("home").join("config.toml"), seed).unwrap();
    let mut said = Vec::new();

    // Process 1: connect with a fake key (listing only), then an explicit full probe sweep.
    let p1 = boot(
        &dir,
        &format!("/connect\nollama\n{KEY}\n/refresh-models --probe\n/exit\n"),
    );
    assert!(
        p1.stdout.contains("connected ollama (0 models verified"),
        "{}",
        p1.stdout
    );
    let at = p1.stdout.find("credential fp-").expect("fingerprint shown") + "credential fp-".len();
    let hex: String = p1.stdout[at..].chars().take(24).collect();
    assert!(
        hex.len() == 24 && hex.chars().all(|c| c.is_ascii_hexdigit()),
        "{hex}"
    );
    assert!(
        p1.stdout.contains("ollama: 1 verified, 5 not verified"),
        "{}",
        p1.stdout
    );
    let vault = file(&dir, "credentials.vault");
    assert!(!vault.is_empty() && !String::from_utf8_lossy(&vault).contains(KEY));
    said.push(p1);

    // /models lists only the good model.
    let p2 = boot(&dir, "/models\n\n/exit\n");
    assert!(
        p2.stdout.contains("ollama\n  1. good-model [chat]"),
        "{}",
        p2.stdout
    );
    for other in ["retired", "unentitled", "embed", "disguised"] {
        assert!(!p2.stdout.contains(other), "{}", p2.stdout);
    }
    said.push(p2);

    // /models --failed lists the others by fixed code.
    let p3 = boot(&dir, "/models --failed\n/exit\n");
    for line in [
        "ollama/retired-model ModelRetired",
        "ollama/unentitled-404 ModelUnentitled",
        "ollama/unentitled-404b ModelUnentitled",
        "ollama/text-embed-3 NotChat",
        "ollama/disguised-model Malformed",
    ] {
        assert!(p3.stdout.contains(line), "{line}: {}", p3.stdout);
    }
    assert!(!p3.stdout.contains("good-model") && !p3.stdout.contains("BODYTEXT"));
    said.push(p3);

    // Choose the good model; then a NEW process chats through the broker and reaches the mock.
    said.push(boot(&dir, "/models\n1\n/exit\n"));
    let config = String::from_utf8(file(&dir, "config.toml")).unwrap();
    assert!(config.contains("model = \"ollama/good-model\""), "{config}");
    let p5 = boot(&dir, "hello\n/exit\n");
    assert!(p5.stdout.contains("hi"), "{}", p5.stdout);
    let sent = chats(&mock);
    assert_eq!(sent.len(), 1);
    assert!(sent[0].to_ascii_lowercase().contains(&format!(
        "authorization: bearer {}",
        KEY.to_ascii_lowercase()
    )));
    assert!(sent[0].contains("\"model\":\"good-model\""));
    said.push(p5);

    // Delete: vault, cache and active state go; the next turn sends nothing.
    let p6 = boot(&dir, "/connect\nollama\n2\nhello\n/exit\n");
    assert!(p6.stdout.contains("disconnected ollama"), "{}", p6.stdout);
    assert!(p6.stderr.contains("active model cleared"), "{}", p6.stderr);
    assert!(p6.stderr.contains("no model selected"), "{}", p6.stderr);
    assert_eq!(
        chats(&mock).len(),
        1,
        "no chat reached the mock after delete"
    );
    let paths = AppPaths {
        athena_home: dir.join("home"),
        config_file: dir.join("home").join("config.toml"),
        sessions_dir: dir.join("s"),
    };
    assert!(crate::credentials::load_credentials(&paths)
        .unwrap()
        .is_empty());
    let p7 = boot(&dir, "hello\n/exit\n");
    assert!(p7.stderr.contains("no model selected"), "{}", p7.stderr);
    said.push(p6);
    said.push(p7);

    // Nothing sensitive anywhere: outputs, vault, cache, config.
    let secrets = [KEY, "BODYTEXT", "Bearer", "authorization"];
    let files = ["credentials.vault", "catalog_cache.json", "config.toml"].map(|n| file(&dir, n));
    for text in said.iter().flat_map(|s| [&s.stdout, &s.stderr]) {
        for s in secrets {
            assert!(
                !text.to_ascii_lowercase().contains(&s.to_ascii_lowercase()),
                "{s} in {text}"
            );
        }
    }
    for bytes in &files {
        let text = String::from_utf8_lossy(bytes).to_ascii_lowercase();
        for s in secrets {
            assert!(!text.contains(&s.to_ascii_lowercase()), "{s} in a file");
        }
    }
    assert!(!files[1].is_empty(), "the cache file exists");
}

const DEAD_URL: &str = "http://127.0.0.1:9/v1";
const NEMOTRON: &str = "nvidia/nemotron-3-ultra-550b-a55b";
static CATALOG: [(&str, Beh); 31] = [
    (NEMOTRON, Beh::Good),
    ("m01", Beh::Good),
    ("m02", Beh::Good),
    ("m03", Beh::Good),
    ("m04", Beh::Good),
    ("m05", Beh::Good),
    ("m06", Beh::Good),
    ("m07", Beh::Good),
    ("m08", Beh::Good),
    ("m09", Beh::Good),
    ("m10", Beh::Good),
    ("m11", Beh::Good),
    ("m12", Beh::Good),
    ("m13", Beh::Good),
    ("m14", Beh::Good),
    ("m15", Beh::Good),
    ("m16", Beh::Good),
    ("m17", Beh::Good),
    ("m18", Beh::Good),
    ("m19", Beh::Good),
    ("m20", Beh::Good),
    ("m21", Beh::Good),
    ("m22", Beh::Good),
    ("m23", Beh::Good),
    ("m24", Beh::Good),
    ("m25", Beh::Good),
    ("m26", Beh::Good),
    ("m27", Beh::Good),
    ("m28", Beh::Good),
    ("m29", Beh::Good),
    ("m30", Beh::Good),
];

fn seed_provider(dir: &std::path::Path, name: &str, base: &str) {
    std::fs::create_dir_all(dir.join("home")).unwrap();
    let seed = format!("[providers.{name}]\nbase_url = \"{base}\"\n");
    std::fs::write(dir.join("home").join("config.toml"), seed).unwrap();
}

/// Rewrites the provider's cache entry as fetched long ago, so every lookup is `Expired`.
fn store_stale(dir: &std::path::Path, name: &str, base: &str, models: Vec<ModelEntry>) {
    let home = dir.join("home");
    let target = Target {
        provider: name.to_owned(),
        base_url: base.to_owned(),
        key: None,
    };
    let key = scan::cache_key(&scan::fp_key(&home), &target);
    Cache::default()
        .put(key, models, 1)
        .save(&cache_path(&home))
        .unwrap();
}

fn temp_dir(tag: &str) -> Temp {
    Temp(std::env::temp_dir().join(format!("athena-{tag}-{}", std::process::id())))
}

fn probed(id: &str, state: State, verdict: Verdict) -> ModelEntry {
    let caps = Capabilities {
        chat: Cap::Verified,
        ..Capabilities::default()
    };
    ModelEntry {
        state,
        caps,
        verified_at: Some(1),
        latency_ms: Some(420),
        verdict: Some(verdict),
        ..ModelEntry::discovered(id)
    }
}

#[test]
fn an_expired_listing_still_shows_ready_models_and_hides_failed_ones() {
    let guard = temp_dir("expired");
    let dir = &guard.0;
    seed_provider(dir, "ollama", DEAD_URL);
    let mut models = vec![
        probed("fast-one", State::Verified, Verdict::Verified),
        probed("slow-one", State::Slow, Verdict::Slow),
        probed("gone-one", State::Unavailable, Verdict::ModelRetired),
    ];
    let unprobed = (0..29).map(|n| {
        ModelEntry::discovered(&format!("plain{n:02}")).advance(State::PendingVerification)
    });
    models.extend(unprobed);
    store_stale(dir, "ollama", DEAD_URL, models);

    let picker = boot(dir, "/models\n\n/exit\n");
    let listed: Vec<&str> = picker.stdout.lines().filter(|l| l.contains(". ")).collect();
    assert_eq!(listed.len(), 31, "{}", picker.stdout);
    assert!(listed.iter().all(|l| l.ends_with("[ready]")), "{listed:?}");
    assert!(picker.stdout.contains("fast-one") && picker.stdout.contains("slow-one"));
    assert!(!picker.stdout.contains("gone-one") && !picker.stdout.contains("verified"));

    let failed = boot(dir, "/models --failed\n/exit\n");
    assert!(
        failed.stdout.contains("ollama/gone-one ModelRetired"),
        "{}",
        failed.stdout
    );
    assert!(!failed.stdout.contains("fast-one"), "{}", failed.stdout);
}

#[test]
fn models_lists_the_nemotron_catalog_after_the_cache_went_stale() {
    let guard = temp_dir("catalog");
    let dir = &guard.0;
    let mock = Mock::start(&CATALOG);
    seed_provider(dir, "ollama", &mock.base);
    let refreshed = boot(dir, "/refresh-models\n/exit\n");
    assert!(
        refreshed
            .stdout
            .contains("ollama: 1 verified, 30 not verified"),
        "{}",
        refreshed.stdout
    );
    // The same listing, aged past its TTL: what the next day's session finds on disk.
    let home = dir.join("home");
    let target = Target {
        provider: "ollama".to_owned(),
        base_url: mock.base.clone(),
        key: None,
    };
    let key = scan::cache_key(&scan::fp_key(&home), &target);
    let listing = Cache::load(&cache_path(&home)).models(&key);
    assert_eq!(listing.len(), 31);
    store_stale(dir, "ollama", &mock.base, listing);

    let picker = boot(dir, "/models\n\n/exit\n");
    assert!(picker.stdout.contains(NEMOTRON), "{}", picker.stdout);
    assert_eq!(picker.stdout.matches("[ready]").count(), 31);
}

#[test]
fn verify_model_probes_one_model_records_its_verdict_and_refuses_unknown_providers() {
    let dir = std::env::temp_dir().join(format!("athena-verify-{}", std::process::id()));
    let _guard = Temp(dir.clone());
    let mock = Mock::start(&MIX);
    std::fs::create_dir_all(dir.join("home")).unwrap();
    let seed = format!("[providers.ollama]\nbase_url = \"{}\"\n", mock.base);
    std::fs::write(dir.join("home").join("config.toml"), seed).unwrap();
    boot(&dir, &format!("/connect\nollama\n{KEY}\n/exit\n"));
    let probed = |m: &Mock| m.heads().iter().filter(|h| h.contains("POST")).count();
    let before = probed(&mock);

    let ok = boot(&dir, "/verify-model ollama/good-model\n/exit\n");
    let line = ok
        .stdout
        .lines()
        .find(|l| l.starts_with("ollama/good-model: Verified "));
    assert!(line.is_some_and(|l| l.ends_with("ms")), "{}", ok.stdout);
    assert_eq!(probed(&mock), before + 1, "exactly one live probe");

    let gone = boot(
        &dir,
        "/verify-model ollama/retired-model\n/models --failed\n/exit\n",
    );
    assert!(
        gone.stdout.contains("ollama/retired-model: ModelRetired\n"),
        "{}",
        gone.stdout
    );
    assert!(
        gone.stdout.contains("ollama/retired-model ModelRetired"),
        "{}",
        gone.stdout
    );
    assert!(!gone.stdout.contains("BODYTEXT") && !gone.stderr.contains("BODYTEXT"));
    assert_eq!(probed(&mock), before + 2);

    let sent = mock.heads().len();
    for bad in ["", "nosuch/x", "ollama", "ollama/"] {
        let r = boot(&dir, &format!("/verify-model {bad}\n/exit\n"));
        assert!(
            r.stderr.contains("usage: /verify-model <provider/model>"),
            "{bad}: {}",
            r.stderr
        );
        assert!(!r.stderr.contains("unknown command"), "{bad}");
    }
    assert_eq!(
        mock.heads().len(),
        sent,
        "a refused command makes no request"
    );
}
