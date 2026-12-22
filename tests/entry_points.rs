//! The real entry points (`athena models`, `athena exec`) against a loopback endpoint that answers
//! only the bearer token its local connection stored. A path that reaches the endpoint without that
//! token, or past a policy that forbids it, fails here. No real network, no OS keyring.

use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::thread::JoinHandle;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

mod common;
use common::accept_within;

const TOKEN: &str = "local-tok-entry-0001";
const PASSPHRASE: &str = "pass-test-0001";
const KEY_VARS: [&str; 5] = [
    "ATHENA_API_KEY",
    "OLLAMA_API_KEY",
    "OPENAI_API_KEY",
    "ATHENA_MODEL",
    "ATHENA_MODE",
];
const MODELS: &str = r#"{"data":[{"id":"mock-1"},{"id":"other"}]}"#;
const SSE: &str = "data: {\"choices\":[{\"delta\":{\"content\":\"hello\"}}]}\n\ndata: [DONE]\n\n";

struct Sandbox {
    root: PathBuf,
}

impl Sandbox {
    fn new(label: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "athena-entry-{}-{nanos}-{label}",
            std::process::id()
        ));
        fs::create_dir_all(root.join("home")).unwrap();
        Self { root }
    }

    fn home(&self) -> PathBuf {
        self.root.join("home")
    }

    fn run(&self, args: &[&str], stdin: &str) -> Output {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_athena"));
        cmd.args(args)
            .current_dir(&self.root)
            .env("HOME", self.home())
            .env("USERPROFILE", self.home())
            .env("ATHENA_HOME", self.home())
            .env("ATHENA_VAULT_PASSPHRASE", PASSPHRASE)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for var in KEY_VARS {
            cmd.env_remove(var);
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
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn assert_no_token(out: &Output) {
    assert!(!text(&out.stdout).contains(TOKEN), "token leaked to stdout");
    assert!(!text(&out.stderr).contains(TOKEN), "token leaked to stderr");
}

/// Reads one request head and returns it with the declared body length.
fn read_head(conn: &mut TcpStream) -> (String, usize) {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        conn.read_exact(&mut byte).unwrap();
        head.push(byte[0]);
    }
    let text = String::from_utf8_lossy(&head).into_owned();
    let len = text
        .to_lowercase()
        .lines()
        .find_map(|l| l.strip_prefix("content-length:"))
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(0);
    (text, len)
}

/// The status, content type and body for one request: 401 unless the bearer token matches.
fn answer(head: &str) -> (&'static str, &'static str, &'static str) {
    let bearer = format!("authorization: bearer {}", TOKEN.to_lowercase());
    if !head.contains(bearer.as_str()) {
        return (
            "401 Unauthorized",
            "application/json",
            r#"{"error":{"message":"unauthorized"}}"#,
        );
    }
    if head.starts_with("get /v1/models ") {
        ("200 OK", "application/json", MODELS)
    } else if head.starts_with("post /v1/chat/completions ") {
        ("200 OK", "text/event-stream", SSE)
    } else {
        ("404 Not Found", "application/json", "{}")
    }
}

/// The clock for a connection runs while a debug build starts, which can be slow on a busy machine.
const CONNECT_WAIT: Duration = Duration::from_secs(30);

/// Serves up to `expected` connections and returns each request head, lowercased. Stops early when
/// no connection arrives within `wait`, so a request that should not happen is seen as missing.
fn endpoint(expected: usize, wait: Duration) -> (u16, JoinHandle<Vec<String>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = std::thread::spawn(move || {
        let mut heads = Vec::new();
        while heads.len() < expected {
            let Ok(mut conn) = accept_within(&listener, wait) else {
                break;
            };
            let (head, body_len) = read_head(&mut conn);
            let mut body = vec![0u8; body_len];
            conn.read_exact(&mut body).unwrap();
            let (status, kind, reply) = answer(&head.to_lowercase());
            let response = format!(
                "HTTP/1.1 {status}\r\nContent-Type: {kind}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}",
                reply.len()
            );
            conn.write_all(response.as_bytes()).unwrap();
            heads.push(head.to_lowercase());
        }
        heads
    });
    (port, handle)
}

/// Stores the endpoint and its token through the real `athena auth local connect` command.
fn connect_endpoint(sb: &Sandbox, port: u16) {
    let url = format!("http://127.0.0.1:{port}/v1");
    let out = sb.run(
        &[
            "auth",
            "local",
            "connect",
            "ollama",
            "--endpoint",
            &url,
            "--token-stdin",
        ],
        &format!("{TOKEN}\n"),
    );
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert_no_token(&out);
}

#[test]
fn models_lists_through_the_endpoint_with_its_stored_token() {
    // One probe from the connect, then the live listing.
    let (port, server) = endpoint(2, CONNECT_WAIT);
    let sb = Sandbox::new("models");
    connect_endpoint(&sb, port);

    let out = sb.run(&["models", "ollama"], "");
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert_eq!(text(&out.stdout), "mock-1\nother\n");
    assert_no_token(&out);

    let heads = server.join().unwrap();
    assert_eq!(heads.len(), 2, "{heads:?}");
    assert!(heads[1].starts_with("get /v1/models "), "{}", heads[1]);
}

#[test]
fn exec_sends_its_chat_request_with_the_endpoint_token() {
    let (port, server) = endpoint(2, CONNECT_WAIT);
    let sb = Sandbox::new("exec");
    connect_endpoint(&sb, port);

    let out = sb.run(&["exec", "-m", "ollama/mock-1", "hi"], "");
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert!(text(&out.stdout).contains("hello"), "{}", text(&out.stdout));
    assert_no_token(&out);

    let heads = server.join().unwrap();
    assert_eq!(heads.len(), 2, "{heads:?}");
    assert!(
        heads[1].starts_with("post /v1/chat/completions "),
        "{}",
        heads[1]
    );
}

#[test]
fn exec_under_oauth_only_never_reaches_the_endpoint() {
    // The connect probe is the only request allowed; a refused exec must not connect at all.
    let (port, server) = endpoint(2, CONNECT_WAIT);
    let sb = Sandbox::new("policy");
    connect_endpoint(&sb, port);
    let set = sb.run(&["auth", "policy", "set", "ollama", "oauth_only"], "");
    assert_eq!(set.status.code(), Some(0), "{}", text(&set.stderr));

    let out = sb.run(&["exec", "-m", "ollama/mock-1", "hi"], "");
    assert!(!out.status.success(), "{}", text(&out.stdout));
    assert!(!text(&out.stdout).contains("hello"));
    assert_no_token(&out);

    // The server is still listening, so the next request it sees is this one unless exec sent one.
    let mut last = TcpStream::connect(("127.0.0.1", port)).unwrap();
    last.write_all(b"GET /sentinel HTTP/1.1\r\n\r\n").unwrap();
    let heads = server.join().unwrap();
    assert_eq!(heads.len(), 2, "{heads:?}");
    assert!(
        heads[1].starts_with("get /sentinel "),
        "only the connect probe may connect: {heads:?}"
    );
}
