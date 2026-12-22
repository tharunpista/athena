//! Adversarial and crash-recovery checks against the real `athena` binary. A refused request must
//! never reach a mock server, and no stored secret may appear in any output.

use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

mod common;
use common::accept_within;

const KEY: &str = "sk-test-ADVERSARIAL-0001";
const PASSPHRASE: &str = "pass-test-0001";
const SHORT: Duration = Duration::from_millis(300);
const PATIENT: Duration = Duration::from_secs(10);
const VAULT: &str = "credentials.vault";
/// How far ahead the expiry is set: wide enough that a loaded machine still sets it in the future.
const EXPIRY_MARGIN: Duration = Duration::from_secs(3);

struct Sandbox {
    root: PathBuf,
}

impl Sandbox {
    fn new(label: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root =
            std::env::temp_dir().join(format!("athena-adv-{}-{nanos}-{label}", std::process::id()));
        fs::create_dir_all(root.join("home")).unwrap();
        fs::create_dir_all(root.join("ws")).unwrap();
        Self { root }
    }

    fn home(&self) -> PathBuf {
        self.root.join("home")
    }

    fn configure_ollama(&self, base_url: &str) {
        let config = format!("[providers.ollama]\nbase_url = \"{base_url}\"\n");
        fs::write(self.home().join("config.toml"), config).unwrap();
    }

    /// Runs `athena` in the workspace with a fixed ATHENA_HOME and the given extra variables.
    fn run(&self, args: &[&str], stdin: &str, extra: &[(&str, &str)]) -> Output {
        let home = self.home();
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_athena"));
        cmd.args(args)
            .current_dir(self.root.join("ws"))
            .env("HOME", &home)
            .env("USERPROFILE", &home)
            .env("ATHENA_HOME", &home)
            .env("ATHENA_VAULT_PASSPHRASE", PASSPHRASE)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for var in [
            "ATHENA_API_KEY",
            "OLLAMA_API_KEY",
            "ATHENA_MODEL",
            "ATHENA_MODE",
            "ATHENA_MAX_TURNS",
        ] {
            cmd.env_remove(var);
        }
        for (name, value) in extra {
            cmd.env(name, value);
        }
        let mut child = cmd.spawn().expect("athena runs");
        child
            .stdin
            .take()
            .unwrap()
            .write_all(stdin.as_bytes())
            .unwrap();
        child.wait_with_output().unwrap()
    }

    fn register(&self, provider: &str, account: &str, key: &str) {
        let out = self.run(
            &["auth", "register", provider, account],
            &format!("{key}\n"),
            &[],
        );
        assert!(out.status.success(), "{}", text(&out));
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn text(out: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

fn assert_no_secret(out: &Output, secret: &str) {
    assert!(
        !text(out).contains(secret),
        "a stored secret reached the output"
    );
}

fn port(listener: &TcpListener) -> u16 {
    listener.local_addr().unwrap().port()
}

/// True when a connection arrived within `wait`: a request reached this listener.
fn reached(listener: &TcpListener, wait: Duration) -> bool {
    accept_within(listener, wait).is_ok()
}

/// Serves one request with `reply` and returns its head, or `None` if no connection arrived.
fn serve_once(listener: &TcpListener, reply: &str) -> Option<String> {
    let mut conn = accept_within(listener, PATIENT).ok()?;
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        conn.read_exact(&mut byte).ok()?;
        head.push(byte[0]);
    }
    let head = String::from_utf8_lossy(&head).into_owned();
    let len: usize = head
        .to_ascii_lowercase()
        .lines()
        .find_map(|l| l.strip_prefix("content-length:"))
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(0);
    let mut body = vec![0u8; len];
    conn.read_exact(&mut body).ok()?;
    conn.write_all(reply.as_bytes()).ok()?;
    Some(head)
}

/// Config for the hosted provider used by the lifecycle tests: no keyless fallback exists for it,
/// so a refused credential cannot be replaced by an unauthenticated request.
fn configure_openai(sb: &Sandbox) {
    let config = "[providers.openai]\nbase_url = \"https://api.openai.test/v1\"\n";
    fs::write(sb.home().join("config.toml"), config).unwrap();
}

/// `ollama` defaults to `local_only`, which refuses API keys. Tests that must put a key in flight
/// opt in explicitly, the way an operator would.
fn allow_ollama_keys(sb: &Sandbox) {
    let out = sb.run(
        &["auth", "policy", "set", "ollama", "any_configured"],
        "",
        &[],
    );
    assert!(out.status.success(), "{}", text(&out));
}

fn exec_openai(sb: &Sandbox) -> Output {
    sb.run(&["exec", "hi"], "", &[("ATHENA_MODEL", "openai/gpt-5.5")])
}

#[test]
fn an_expired_key_is_refused_before_any_request() {
    let sb = Sandbox::new("expired");
    configure_openai(&sb);
    sb.register("openai", "work", KEY);
    let soon = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + EXPIRY_MARGIN.as_secs();
    let expire = sb.run(
        &[
            "auth",
            "expire",
            "openai",
            "work",
            "--at",
            &soon.to_string(),
        ],
        "",
        &[],
    );
    assert!(expire.status.success(), "{}", text(&expire));
    std::thread::sleep(EXPIRY_MARGIN + Duration::from_secs(1));

    let out = exec_openai(&sb);
    assert!(!out.status.success(), "{}", text(&out));
    assert!(
        text(&out).contains("no credential allowed"),
        "{}",
        text(&out)
    );
    assert_no_secret(&out, KEY);
    let listed = sb.run(&["auth", "accounts", "openai"], "", &[]);
    assert!(text(&listed).contains("Expired"), "{}", text(&listed));
}

#[test]
fn a_revoked_key_is_refused_before_any_request() {
    let sb = Sandbox::new("revoked");
    configure_openai(&sb);
    sb.register("openai", "work", KEY);
    let revoke = sb.run(&["auth", "revoke", "openai", "work"], "", &[]);
    assert!(revoke.status.success(), "{}", text(&revoke));

    let out = exec_openai(&sb);
    assert!(!out.status.success(), "{}", text(&out));
    assert!(
        text(&out).contains("no credential allowed"),
        "{}",
        text(&out)
    );
    assert_no_secret(&out, KEY);
    let listed = sb.run(&["auth", "accounts", "openai"], "", &[]);
    assert!(text(&listed).contains("Revoked"), "{}", text(&listed));
}

#[test]
fn a_key_is_never_sent_to_an_unsafe_destination() {
    let sb = Sandbox::new("destinations");
    allow_ollama_keys(&sb);
    sb.register("ollama", "work", KEY);
    // Metadata address, private LAN without --allow-lan, and plain HTTP to a public host.
    for base in [
        "http://169.254.169.254/v1",
        "http://10.0.0.5:8080/v1",
        "http://api.example.test/v1",
    ] {
        sb.configure_ollama(base);
        let out = sb.run(
            &["exec", "hi"],
            "",
            &[("ATHENA_MODEL", "ollama/mock-1"), ("OLLAMA_API_KEY", KEY)],
        );
        assert!(!out.status.success(), "{base} was accepted: {}", text(&out));
        assert_no_secret(&out, KEY);
    }
}

#[test]
fn a_credential_bearing_redirect_is_not_followed() {
    let sb = Sandbox::new("redirect");
    allow_ollama_keys(&sb);
    let front = TcpListener::bind("127.0.0.1:0").unwrap();
    let target = TcpListener::bind("127.0.0.1:0").unwrap();
    let reply = format!(
        "HTTP/1.1 307 Temporary Redirect\r\nLocation: http://127.0.0.1:{}/v1/chat/completions\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        port(&target)
    );
    sb.configure_ollama(&format!("http://127.0.0.1:{}/v1", port(&front)));
    let server = std::thread::spawn(move || serve_once(&front, &reply));

    let out = sb.run(
        &["exec", "hi"],
        "",
        &[("ATHENA_MODEL", "ollama/mock-1"), ("OLLAMA_API_KEY", KEY)],
    );
    assert_no_secret(&out, KEY);
    let head = server
        .join()
        .unwrap()
        .unwrap_or_else(|| panic!("the first hop got no request: {}", text(&out)));
    assert!(
        head.to_ascii_lowercase().contains("authorization:"),
        "the key route was not used"
    );
    assert!(!out.status.success(), "{}", text(&out));
    assert!(
        !reached(&target, SHORT),
        "the redirect target was contacted"
    );
    assert_no_secret(&out, KEY);
}

#[test]
fn a_truncated_vault_fails_closed_and_is_never_reset() {
    let sb = Sandbox::new("truncated");
    sb.register("openai", "work", KEY);
    let vault = sb.home().join(VAULT);
    let bytes = fs::read(&vault).unwrap();
    fs::write(&vault, &bytes[..bytes.len() / 2]).unwrap();
    let damaged = fs::read(&vault).unwrap();

    let listed = sb.run(&["auth", "accounts", "openai"], "", &[]);
    assert!(!listed.status.success(), "{}", text(&listed));
    assert_no_secret(&listed, KEY);

    let written = sb.run(
        &["auth", "register", "openai", "other"],
        &format!("{KEY}\n"),
        &[],
    );
    assert!(!written.status.success(), "{}", text(&written));
    assert_no_secret(&written, KEY);
    assert_eq!(
        fs::read(&vault).unwrap(),
        damaged,
        "the damaged vault changed"
    );
}

#[test]
fn a_leftover_temp_file_does_not_disturb_active_credentials() {
    let sb = Sandbox::new("leftover");
    sb.register("openai", "work", KEY);
    let vault = sb.home().join(VAULT);
    let before = fs::read(&vault).unwrap();
    fs::write(
        sb.home().join("credentials.vault.00ff.tmp"),
        b"half-written",
    )
    .unwrap();

    let listed = sb.run(&["auth", "accounts", "openai"], "", &[]);
    assert!(listed.status.success(), "{}", text(&listed));
    assert!(text(&listed).contains("work"), "{}", text(&listed));
    assert_no_secret(&listed, KEY);
    assert_eq!(fs::read(&vault).unwrap(), before, "the vault changed");
}

#[test]
fn a_plaintext_credentials_file_is_migrated_into_the_vault_and_removed() {
    let sb = Sandbox::new("migrate");
    let legacy = sb.home().join("credentials.json");
    fs::write(&legacy, format!(r#"{{"openai":"{KEY}"}}"#)).unwrap();

    let listed = sb.run(&["auth", "accounts", "openai"], "", &[]);
    assert!(listed.status.success(), "{}", text(&listed));
    assert!(!legacy.exists(), "the plaintext file survived migration");
    let vault = fs::read(sb.home().join(VAULT)).unwrap();
    assert!(
        !vault.windows(KEY.len()).any(|w| w == KEY.as_bytes()),
        "the migrated vault holds plaintext"
    );
    assert_no_secret(&listed, KEY);
}
