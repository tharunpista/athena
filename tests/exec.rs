//! `athena exec` end to end against a loopback mock provider (no real network).

use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::thread::JoinHandle;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

mod common;
use common::accept_within;

use serde_json::{json, Value};

struct Sandbox {
    root: PathBuf,
}

impl Sandbox {
    fn new(label: &str, port: u16) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "athena-exec-{}-{nanos}-{label}",
            std::process::id()
        ));
        fs::create_dir_all(root.join("home")).unwrap();
        fs::create_dir_all(root.join("ws")).unwrap();
        let config = format!("[providers.ollama]\nbase_url = \"http://127.0.0.1:{port}/v1\"\n");
        fs::write(root.join("home").join("config.toml"), config).unwrap();
        Self { root }
    }

    fn ws(&self) -> PathBuf {
        self.root.join("ws")
    }

    /// Runs `athena` with the workspace as cwd and piped, empty stdin (not a terminal).
    fn run(&self, args: &[&str]) -> Output {
        self.run_on_path(args, None)
    }

    fn run_on_path(&self, args: &[&str], path: Option<std::ffi::OsString>) -> Output {
        let home = self.root.join("home");
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_athena"));
        cmd.args(args)
            .current_dir(self.ws())
            .env("HOME", &home)
            .env("USERPROFILE", &home)
            .env("ATHENA_HOME", &home)
            // Without it the vault would use the real OS keyring.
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
        cmd.env_remove("ANTHROPIC_API_KEY");
        if let Some(path) = path {
            cmd.env("PATH", path);
        }
        let child = cmd.spawn().expect("athena runs");
        child.wait_with_output().unwrap()
    }

    /// Only config.toml and the files the test itself expects may exist.
    fn assert_only(&self, created_in_ws: &[&str]) {
        let mut found = Vec::new();
        collect(&self.root, &self.root, &mut found);
        // A successful run now saves its transcript; tests/sessions.rs covers that.
        found.retain(|f| !f.starts_with("home/sessions/"));
        found.sort();
        let mut want: Vec<String> = vec!["home/config.toml".into()];
        want.extend(created_in_ws.iter().map(|f| format!("ws/{f}")));
        want.sort();
        assert_eq!(found, want);
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn collect(base: &Path, dir: &Path, out: &mut Vec<String>) {
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            collect(base, &path, out);
        } else {
            let rel = path.strip_prefix(base).unwrap();
            out.push(rel.to_string_lossy().replace('\\', "/"));
        }
    }
}

fn sse(deltas: &[Value]) -> String {
    let mut body = String::new();
    for delta in deltas {
        body.push_str(&format!(
            "data: {}\n\n",
            json!({"choices": [{"delta": delta}]})
        ));
    }
    body.push_str("data: [DONE]\n\n");
    body
}

fn tool_call_response(name: &str, args: &Value) -> String {
    let text = args.to_string();
    let (a, b) = text.split_at(text.len() / 2);
    sse(&[
        json!({"tool_calls": [{"index": 0, "id": "call_1", "type": "function",
            "function": {"name": name, "arguments": a}}]}),
        json!({"tool_calls": [{"index": 0, "function": {"arguments": b}}]}),
    ])
}

fn text_response(text: &str) -> String {
    sse(&[json!({"content": text})])
}

/// Serves one scripted SSE response per connection; the handle yields every request body.
fn mock_server(responses: Vec<String>) -> (u16, JoinHandle<Vec<Value>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = std::thread::spawn(move || {
        let mut bodies = Vec::new();
        for response in responses {
            let mut conn = accept_within(&listener, Duration::from_secs(10))
                .expect("mock server: no connection within 10s");
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") {
                conn.read_exact(&mut byte).unwrap();
                head.push(byte[0]);
            }
            let head_text = String::from_utf8_lossy(&head).to_ascii_lowercase();
            let len: usize = head_text
                .lines()
                .find_map(|l| l.strip_prefix("content-length:"))
                .and_then(|v| v.trim().parse().ok())
                .unwrap_or(0);
            let mut body = vec![0u8; len];
            conn.read_exact(&mut body).unwrap();
            bodies.push(serde_json::from_slice(&body).unwrap());
            let reply = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n{response}"
            );
            conn.write_all(reply.as_bytes()).unwrap();
        }
        bodies
    });
    (port, handle)
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn write_call() -> String {
    tool_call_response(
        "write_file",
        &json!({"path": "out.txt", "content": "hello"}),
    )
}

#[test]
fn write_file_tool_call_round_trip_in_auto_mode() {
    let (port, server) = mock_server(vec![write_call(), text_response("all done")]);
    let sb = Sandbox::new("auto", port);
    let out = sb.run(&[
        "--model",
        "ollama/m",
        "--mode",
        "auto",
        "exec",
        "make a file",
    ]);
    let bodies = server.join().unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert_eq!(text(&out.stdout).trim(), "all done");
    assert_eq!(
        fs::read_to_string(sb.ws().join("out.txt")).unwrap(),
        "hello"
    );
    sb.assert_only(&["out.txt"]);

    assert_eq!(bodies[0]["model"], "m");
    assert_eq!(bodies[0]["messages"][0]["role"], "system");
    assert_eq!(bodies[0]["messages"][1]["content"], "make a file");
    assert!(bodies[0]["tools"].as_array().is_some_and(|t| !t.is_empty()));
    let second = bodies[1]["messages"].as_array().unwrap();
    assert_eq!(second[0]["role"], "system");
    assert_eq!(second[2]["role"], "assistant");
    assert_eq!(second[2]["tool_calls"][0]["function"]["name"], "write_file");
    assert_eq!(second[3]["role"], "tool");
    assert_eq!(second[3]["tool_call_id"], "call_1");
}

#[test]
fn json_mode_prints_only_json_events_ending_with_done() {
    let (port, server) = mock_server(vec![write_call(), text_response("fin")]);
    let sb = Sandbox::new("json", port);
    let out = sb.run(&[
        "--model", "ollama/m", "--mode", "auto", "exec", "--json", "go",
    ]);
    server.join().unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let events: Vec<Value> = text(&out.stdout)
        .lines()
        .map(|l| serde_json::from_str(l).expect(l))
        .collect();
    let kinds: Vec<&str> = events.iter().map(|e| e["type"].as_str().unwrap()).collect();
    assert!(kinds.contains(&"tool_call") && kinds.contains(&"tool_result"));
    assert_eq!(kinds.last(), Some(&"done"));
}

#[test]
fn unattended_manual_mode_blocks_with_exit_5_and_writes_nothing() {
    let (port, server) = mock_server(vec![write_call()]);
    let sb = Sandbox::new("manual", port);
    let out = sb.run(&["--model", "ollama/m", "--mode", "manual", "exec", "go"]);
    server.join().unwrap();
    assert_eq!(out.status.code(), Some(5), "{}", text(&out.stderr));
    assert!(text(&out.stderr).contains("write_file"));
    // Both streams are named: a redirected stderr hides the question as surely as a piped stdin.
    assert!(
        text(&out.stderr).contains("stdin and stderr"),
        "{}",
        text(&out.stderr)
    );
    assert!(!text(&out.stdout).contains("wrote"));
    sb.assert_only(&[]);
}

#[test]
fn exec_without_a_model_exits_2() {
    let sb = Sandbox::new("nomodel", 1);
    let out = sb.run(&["exec", "hi"]);
    assert_eq!(out.status.code(), Some(2), "{}", text(&out.stderr));
    assert!(text(&out.stdout).is_empty());
    sb.assert_only(&[]);
}

#[test]
fn exec_without_prompt_and_empty_stdin_is_a_usage_error() {
    let sb = Sandbox::new("noprompt", 1);
    let out = sb.run(&["--model", "ollama/m", "exec"]);
    assert_eq!(out.status.code(), Some(2), "{}", text(&out.stderr));
}

#[test]
fn agents_md_is_sent_in_the_system_message_and_never_saved() {
    let (port, server) = mock_server(vec![text_response("one"), text_response("two")]);
    let sb = Sandbox::new("agents", port);
    fs::write(sb.ws().join("AGENTS.md"), "Always answer in French.").unwrap();
    let first = sb.run(&["--model", "ollama/m", "exec", "hi"]);
    let second = sb.run(&["--model", "ollama/m", "--resume", "exec", "again"]);
    let bodies = server.join().unwrap();
    assert_eq!(first.status.code(), Some(0), "{}", text(&first.stderr));
    assert_eq!(second.status.code(), Some(0), "{}", text(&second.stderr));
    for body in &bodies {
        let sent = body["messages"].as_array().unwrap();
        assert_eq!(sent[0]["role"], "system");
        let system = sent[0]["content"].as_str().unwrap();
        assert!(system.contains("| Always answer in French."), "{system}");
        assert!(system.contains("Tool rules"), "{system}");
        assert!(system.contains("ends the run"), "{system}");
        assert_eq!(sent.iter().filter(|m| m["role"] == "system").count(), 1);
    }
    let mut files = Vec::new();
    collect(&sb.root, &sb.root, &mut files);
    let saved: String = files
        .iter()
        .filter(|f| f.contains("sessions/"))
        .map(|f| fs::read_to_string(sb.root.join(f)).unwrap())
        .collect();
    assert!(saved.contains("again"), "{files:?}");
    assert!(!saved.contains("French") && !saved.contains(r#""system""#));
}

#[test]
fn a_secret_in_agents_md_is_never_sent_and_the_run_continues() {
    let (port, server) = mock_server(vec![text_response("fine")]);
    let sb = Sandbox::new("agentskey", port);
    let key = format!("sk-{}", "abcdEFGH1234".repeat(3));
    fs::write(sb.ws().join("AGENTS.md"), format!("key: {key}")).unwrap();
    let out = sb.run(&["--model", "ollama/m", "exec", "hi"]);
    let bodies = server.join().unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert!(!bodies[0].to_string().contains(&key));
    let err = text(&out.stderr);
    assert!(
        err.contains("AGENTS.md left out") && !err.contains(&key),
        "{err}"
    );
}

/// The `exec` route is only known once the lease is taken, so this goes through the real binary.
#[test]
fn a_subscription_exec_neither_reads_nor_reports_agents_md() {
    let sb = Sandbox::new("subagents", 1);
    let bin = sb.root.join("bin");
    fs::create_dir_all(&bin).unwrap();
    #[cfg(windows)]
    fs::write(
        bin.join("claude.cmd"),
        "@echo off\r\nif \"%1\"==\"auth\" exit /b 0\r\nfindstr \"^\" > nul\r\necho from-the-cli\r\n",
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mock = bin.join("claude");
        let script = "#!/bin/sh\n[ \"$1\" = auth ] && exit 0\ncat >/dev/null\necho from-the-cli\n";
        fs::write(&mock, script).unwrap();
        fs::set_permissions(&mock, fs::Permissions::from_mode(0o755)).unwrap();
    }
    fs::write(sb.ws().join("AGENTS.md"), [0xff]).unwrap();
    // The mock goes first, so a real `claude` on PATH is never started.
    let rest = std::env::var_os("PATH").unwrap_or_default();
    let dirs = std::iter::once(bin.clone()).chain(std::env::split_paths(&rest));
    let path = std::env::join_paths(dirs).unwrap();

    let connect = ["auth", "subscription", "connect", "anthropic", "personal"];
    let out = sb.run_on_path(&connect, Some(path.clone()));
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let exec = ["--model", "anthropic/claude-haiku-5-5", "exec", "hi"];
    let out = sb.run_on_path(&exec, Some(path));
    let err = text(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "{err}");
    assert!(
        text(&out.stdout).contains("from-the-cli"),
        "{}",
        text(&out.stdout)
    );
    assert!(!err.contains("AGENTS.md"), "{err}");
}

/// `run` pipes stderr, so this is also `athena exec ... 2>log` for a run needing no approval.
#[test]
fn plan_mode_runs_with_a_redirected_stderr() {
    let (port, server) = mock_server(vec![write_call(), text_response("planned")]);
    let sb = Sandbox::new("plan", port);
    let out = sb.run(&["--model", "ollama/m", "--mode", "plan", "exec", "go"]);
    server.join().unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert_eq!(text(&out.stdout).trim(), "planned");
    sb.assert_only(&[]);
}
