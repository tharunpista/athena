//! `athena auth` and `athena models` end to end against a loopback mock server (no real network).

use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::thread::JoinHandle;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

mod common;
use common::accept_within;

const KEY: &str = "sk-test-SECRET-123";
const KEY_VARS: [&str; 7] = [
    "ATHENA_API_KEY",
    "OLLAMA_API_KEY",
    "OPENAI_API_KEY",
    "OPENROUTER_API_KEY",
    "GROQ_API_KEY",
    "DEEPSEEK_API_KEY",
    "OLLAMA_API_KEY",
];

struct Sandbox {
    root: PathBuf,
}

impl Sandbox {
    fn new(label: &str, config: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "athena-prov-{}-{nanos}-{label}",
            std::process::id()
        ));
        fs::create_dir_all(root.join("home")).unwrap();
        fs::write(root.join("home").join("config.toml"), config).unwrap();
        Self { root }
    }

    fn home(&self) -> PathBuf {
        self.root.join("home")
    }

    /// Runs `athena`, optionally feeding `stdin`, then checks nothing but the seeded config.toml
    /// and the auth flow's credentials.vault exists anywhere in the sandbox.
    fn run(&self, args: &[&str], stdin: &[u8], vars: &[(&str, &str)]) -> Output {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_athena"));
        cmd.args(args)
            .current_dir(&self.root)
            .env("HOME", self.home())
            .env("USERPROFILE", self.home())
            .env("ATHENA_HOME", self.home())
            // Never the real OS keyring.
            .env("ATHENA_VAULT_PASSPHRASE", "pass-test-0001")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for var in KEY_VARS {
            cmd.env_remove(var);
        }
        cmd.envs(vars.iter().copied());
        let mut child = cmd.spawn().expect("athena runs");
        child.stdin.take().unwrap().write_all(stdin).unwrap();
        let out = child.wait_with_output().unwrap();
        assert_only_allowed_files(&self.root);
        out
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn assert_only_allowed_files(dir: &Path) {
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            assert_only_allowed_files(&path);
        } else {
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            assert!(
                ["config.toml", "credentials.vault", "credentials.lock"].contains(&name.as_str()),
                "unexpected file {path:?}"
            );
        }
    }
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn assert_no_key(out: &Output) {
    assert!(!text(&out.stdout).contains(KEY), "key leaked to stdout");
    assert!(!text(&out.stderr).contains(KEY), "key leaked to stderr");
}

/// Answers exactly one `GET /v1/models`; the handle yields the lowercased request head.
fn mock_server() -> (u16, JoinHandle<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = std::thread::spawn(move || {
        let mut conn = accept_within(&listener, Duration::from_secs(10))
            .expect("mock server: no connection within 10s");
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            conn.read_exact(&mut byte).unwrap();
            head.push(byte[0]);
        }
        // Drain any request body: closing with unread bytes resets the socket on Windows.
        let head_text = String::from_utf8_lossy(&head).to_ascii_lowercase();
        let len: usize = head_text
            .lines()
            .find_map(|l| l.strip_prefix("content-length:"))
            .and_then(|v| v.trim().parse().ok())
            .unwrap_or(0);
        conn.read_exact(&mut vec![0u8; len]).unwrap();
        let body = r#"{"data":[{"id":"b"},{"id":"a"},{"id":"a"}]}"#;
        let reply = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        conn.write_all(reply.as_bytes()).unwrap();
        String::from_utf8_lossy(&head).to_lowercase()
    });
    (port, handle)
}

#[test]
fn login_status_models_logout_round_trip() {
    let (port, server) = mock_server();
    let config = format!("[providers.ollama]\nbase_url = \"http://127.0.0.1:{port}/v1\"\n");
    let sb = Sandbox::new("roundtrip", &config);

    // A local-runtime id is local-only by default; this test uses it with a key, so allow that.
    let allow = sb.run(
        &["auth", "policy", "set", "ollama", "any_configured"],
        b"",
        &[],
    );
    assert_eq!(allow.status.code(), Some(0), "{}", text(&allow.stderr));
    let login = sb.run(
        &["auth", "login", "ollama"],
        format!("{KEY}\n").as_bytes(),
        &[],
    );
    assert_eq!(login.status.code(), Some(0), "{}", text(&login.stderr));
    assert!(text(&login.stdout).contains("saved credential for ollama"));
    assert_no_key(&login);
    let vault = fs::read_to_string(sb.home().join("credentials.vault")).unwrap();
    assert!(!vault.contains(KEY), "key stored in clear");

    let status = sb.run(&["auth", "status"], b"", &[]);
    assert_eq!(status.status.code(), Some(0));
    assert!(
        text(&status.stdout).contains("ollama: stored"),
        "{}",
        text(&status.stdout)
    );
    assert_no_key(&status);

    let models = sb.run(&["models", "ollama"], b"", &[]);
    assert_eq!(models.status.code(), Some(0), "{}", text(&models.stderr));
    assert_eq!(text(&models.stdout), "a\nb\n");
    assert_no_key(&models);
    let head = server.join().unwrap();
    assert!(head.starts_with("get /v1/models "), "{head}");
    assert!(head.contains(&format!("authorization: bearer {}", KEY.to_lowercase())));

    let logout = sb.run(&["auth", "logout", "ollama"], b"", &[]);
    assert_eq!(logout.status.code(), Some(0));
    assert!(text(&logout.stdout).contains("removed stored credential for ollama"));

    let after = sb.run(&["auth", "status"], b"", &[]);
    assert!(
        text(&after.stdout).contains("ollama: none"),
        "{}",
        text(&after.stdout)
    );
}

#[test]
fn login_without_a_key_or_with_a_missing_env_var_exits_2() {
    let sb = Sandbox::new("usage", "");
    let empty = sb.run(&["auth", "login", "ollama"], b"", &[]);
    assert_eq!(empty.status.code(), Some(2), "{}", text(&empty.stderr));
    let missing = sb.run(
        &["auth", "login", "ollama", "--from-env", "NOPE_VAR"],
        b"",
        &[],
    );
    assert_eq!(missing.status.code(), Some(2));
    assert!(text(&missing.stderr).contains("NOPE_VAR"));
    assert!(!sb.home().join("credentials.vault").exists());
}

#[test]
fn login_from_env_stores_the_variable_without_printing_it() {
    let sb = Sandbox::new("from-env", "");
    let out = sb.run(
        &["auth", "login", "ollama", "--from-env", "MY_MOCK_KEY"],
        b"",
        &[("MY_MOCK_KEY", KEY)],
    );
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert_no_key(&out);
    let status = sb.run(&["auth", "status"], b"", &[("OPENAI_API_KEY", KEY)]);
    assert!(text(&status.stdout).contains("openai: env: OPENAI_API_KEY"));
    assert_no_key(&status);
}

#[test]
fn models_without_any_provider_exits_2_with_no_output_or_files() {
    let sb = Sandbox::new("no-providers", "");
    fs::remove_file(sb.home().join("config.toml")).unwrap();
    let out = sb.run(&["models"], b"", &[]);
    assert_eq!(out.status.code(), Some(2), "{}", text(&out.stderr));
    assert!(out.stdout.is_empty());
    assert!(text(&out.stderr).contains("no providers to query"));
    assert_eq!(fs::read_dir(&sb.root).unwrap().count(), 1, "only home/");
    assert_eq!(fs::read_dir(sb.home()).unwrap().count(), 0);
}

#[test]
fn explicit_ollama_queries_its_configured_base_url() {
    let (port, server) = mock_server();
    let config = format!(
        "[providers.ollama]
base_url = \"http://127.0.0.1:{port}/v1\"
"
    );
    let sb = Sandbox::new("ollama", &config);
    let out = sb.run(&["models", "ollama"], b"", &[]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert_eq!(
        text(&out.stdout),
        "a
b
"
    );
    let head = server.join().unwrap();
    assert!(head.starts_with("get /v1/models "), "{head}");
}
