//! Credential and model persistence across separate `athena` processes, against a loopback mock.
//! Interactive mode needs a terminal, so `/connect` and `/models` are covered in-process in
//! `src/cmd/interactive/tests.rs`; here every step is a fresh spawned binary on one ATHENA_HOME.

use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::thread::JoinHandle;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

mod common;
use common::accept_within;

const MODELS: &str = r#"{"data":[{"id":"m1"},{"id":"m2"}]}"#;
const SSE: &str = "data: {\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\n\ndata: [DONE]\n\n";

/// Serves `connections` requests (models listing or chat); the handle yields each request.
fn mock(connections: usize) -> (u16, JoinHandle<Vec<String>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = std::thread::spawn(move || {
        let mut seen = Vec::new();
        for _ in 0..connections {
            let mut conn = accept_within(&listener, Duration::from_secs(20))
                .expect("mock server: no connection within 20s");
            let (mut head, mut byte) = (Vec::new(), [0u8; 1]);
            while !head.ends_with(b"\r\n\r\n") {
                conn.read_exact(&mut byte).unwrap();
                head.push(byte[0]);
            }
            let head = String::from_utf8_lossy(&head).into_owned();
            let len: usize = head
                .to_ascii_lowercase()
                .lines()
                .find_map(|l| l.strip_prefix("content-length:").map(str::to_owned))
                .and_then(|v| v.trim().parse().ok())
                .unwrap_or(0);
            let mut body = vec![0u8; len];
            conn.read_exact(&mut body).unwrap();
            let (kind, text) = if head.starts_with("GET /v1/models") {
                ("application/json", MODELS)
            } else {
                ("text/event-stream", SSE)
            };
            let reply = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: {kind}\r\nConnection: close\r\n\r\n{text}"
            );
            conn.write_all(reply.as_bytes()).unwrap();
            seen.push(format!("{head}{}", String::from_utf8_lossy(&body)));
        }
        seen
    });
    (port, handle)
}

struct Sandbox {
    root: PathBuf,
}

impl Sandbox {
    fn new() -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        // Two tests can start within one clock tick, so the time alone is not unique.
        static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let root =
            std::env::temp_dir().join(format!("athena-life-{}-{nanos}-{n}", std::process::id()));
        fs::create_dir_all(root.join("home")).unwrap();
        fs::create_dir_all(root.join("ws")).unwrap();
        Self { root }
    }

    fn home_file(&self, name: &str) -> String {
        fs::read_to_string(self.root.join("home").join(name)).unwrap_or_default()
    }

    /// A new process: ATHENA_HOME, HOME and USERPROFILE all point at the sandbox.
    fn athena(&self, args: &[&str], envs: &[(&str, &str)], stdin: &str) -> Output {
        let home = self.root.join("home");
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_athena"));
        cmd.args(args)
            .current_dir(self.root.join("ws"))
            .env("HOME", &home)
            .env("USERPROFILE", &home)
            .env("ATHENA_HOME", &home)
            // Never the real OS keyring.
            .env("ATHENA_VAULT_PASSPHRASE", "pass-test-0001")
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
        cmd.envs(envs.iter().copied());
        let mut child = cmd.spawn().expect("athena runs");
        child
            .stdin
            .take()
            .unwrap()
            .write_all(stdin.as_bytes())
            .unwrap();
        child.wait_with_output().unwrap()
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn all_text(o: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

fn assert_chat(head: &str, model: &str, key: &str) {
    assert!(head.starts_with("POST /v1/chat/completions"), "{head}");
    assert!(head
        .to_ascii_lowercase()
        .contains(&format!("authorization: bearer {key}")));
    assert!(head.contains(&format!("\"model\":\"{model}\"")), "{head}");
}

#[test]
fn saved_key_and_model_survive_restarts_and_switch_on_the_next_process() {
    let (port, server) = mock(3);
    let sb = Sandbox::new();
    let config = format!(
        "model = \"ollama/m2\"\n[providers.ollama]\nbase_url = \"http://127.0.0.1:{port}/v1\"\n"
    );
    fs::write(sb.root.join("home").join("config.toml"), config).unwrap();

    // A local-runtime id is local-only by default; this test uses it with a key, so allow that.
    let allow = sb.athena(
        &["auth", "policy", "set", "ollama", "any_configured"],
        &[],
        "",
    );
    assert!(allow.status.success(), "{}", all_text(&allow));
    // Process 1: store a key from the environment; it lands in ATHENA_HOME/credentials.vault.
    let login = sb.athena(
        &["auth", "login", "ollama", "--from-env", "OLLAMA_API_KEY"],
        &[("OLLAMA_API_KEY", "sk-one")],
        "",
    );
    assert!(login.status.success(), "{}", all_text(&login));
    let first = sb.home_file("credentials.vault");
    assert!(!first.is_empty() && !first.contains("sk-one"), "{first}");
    assert!(!all_text(&login).contains("sk-one"));

    // Process 2: a brand-new process reads the model from config and the key from the file.
    let doctor = sb.athena(&["doctor"], &[], "");
    assert!(String::from_utf8_lossy(&doctor.stdout).contains("model: ollama/m2"));
    let status = sb.athena(&["auth", "status"], &[], "");
    assert!(String::from_utf8_lossy(&status.stdout).contains("ollama: stored"));
    let listed = sb.athena(&["models", "ollama"], &[], "");
    assert_eq!(
        String::from_utf8_lossy(&listed.stdout),
        "m1\nm2\n",
        "{}",
        all_text(&listed)
    );

    // Process 3: chat with the saved model and key; then replace the key and switch the model.
    let chat = sb.athena(&["exec", "hello"], &[], "");
    assert!(chat.status.success(), "{}", all_text(&chat));
    let relogin = sb.athena(&["auth", "login", "ollama"], &[], "sk-two\n");
    assert!(relogin.status.success(), "{}", all_text(&relogin));
    let switched = sb.athena(&["--model", "ollama/m1", "exec", "hello"], &[], "");
    assert!(switched.status.success(), "{}", all_text(&switched));

    let seen = server.join().unwrap();
    assert!(seen[0]
        .to_ascii_lowercase()
        .contains("authorization: bearer sk-one"));
    assert_chat(&seen[1], "m2", "sk-one");
    assert_chat(&seen[2], "m1", "sk-two");
    // The replaced key is proven by the requests above; on disk neither key is readable.
    let creds = sb.home_file("credentials.vault");
    assert!(creds != first && !creds.contains("sk-"), "{creds}");
    assert!(sb.home_file("credentials.json").is_empty());
    assert!(
        sb.home_file("config.toml")
            .contains("model = \"ollama/m2\""),
        "the flag does not rewrite config"
    );
    for o in [&chat, &switched, &status, &doctor] {
        let text = all_text(o);
        assert!(
            !text.contains("sk-one") && !text.contains("sk-two"),
            "{text}"
        );
    }
}

#[test]
fn interactive_mode_without_a_terminal_still_exits_2_and_writes_nothing() {
    let sb = Sandbox::new();
    let out = sb.athena(&[], &[], "/connect\n");
    assert_eq!(out.status.code(), Some(2), "{}", all_text(&out));
    assert!(all_text(&out).contains("needs a terminal"));
    assert!(sb.home_file("credentials.vault").is_empty() && sb.home_file("config.toml").is_empty());
}
