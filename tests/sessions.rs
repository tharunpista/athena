//! Session persistence end to end against a loopback mock provider (no real network).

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
            "athena-sess-{}-{nanos}-{label}",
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
        let home = self.root.join("home");
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_athena"));
        cmd.args(args)
            .current_dir(self.ws())
            .env("HOME", &home)
            .env("USERPROFILE", &home)
            .env("ATHENA_HOME", &home)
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
        let child = cmd.spawn().expect("athena runs");
        child.wait_with_output().unwrap()
    }

    /// Only config.toml and the files the test itself expects may exist.
    fn assert_only(&self, created_in_ws: &[&str]) {
        let mut found = Vec::new();
        collect(&self.root, &self.root, &mut found);
        found.sort();
        let mut want: Vec<String> = vec!["home/config.toml".into()];
        want.extend(created_in_ws.iter().map(|f| {
            f.strip_prefix("../")
                .map_or(format!("ws/{f}"), str::to_owned)
        }));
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
            // A scripted response may bring its own status line.
            let reply = if response.starts_with("HTTP/") {
                response
            } else {
                format!("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n{response}")
            };
            conn.write_all(reply.as_bytes()).unwrap();
        }
        bodies
    });
    (port, handle)
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

const API_KEY: &str = "sk-super-secret-key-123";

impl Sandbox {
    /// Like `run` but with an API key in the environment.
    fn run_with_key(&self, args: &[&str]) -> Output {
        let home = self.root.join("home");
        Command::new(env!("CARGO_BIN_EXE_athena"))
            .args(args)
            .current_dir(self.ws())
            .env("HOME", &home)
            .env("USERPROFILE", &home)
            .env("ATHENA_HOME", &home)
            .env("ATHENA_VAULT_PASSPHRASE", "pass-test-0001")
            .env("OLLAMA_API_KEY", API_KEY)
            .env_remove("ATHENA_API_KEY")
            .env_remove("ATHENA_MODEL")
            .env_remove("ATHENA_MODE")
            .env_remove("ATHENA_MAX_TURNS")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("athena runs")
            .wait_with_output()
            .unwrap()
    }
}

fn write_call() -> String {
    tool_call_response(
        "write_file",
        &json!({"path": "out.txt", "content": "hello"}),
    )
}

fn session_id(out: &Output) -> String {
    text(&out.stderr)
        .lines()
        .find_map(|l| l.strip_prefix("session: "))
        .expect("stderr names the session")
        .trim()
        .to_owned()
}

fn session_rel(id: &str) -> String {
    format!("../home/sessions/{id}.jsonl")
}

fn session_lines(sb: &Sandbox, id: &str) -> Vec<Value> {
    fs::read_to_string(sb.ws().join(session_rel(id)))
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

fn modified(sb: &Sandbox, id: &str) -> u64 {
    fs::metadata(sb.ws().join(session_rel(id)))
        .unwrap()
        .modified()
        .unwrap()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

#[test]
fn exec_saves_a_secret_free_two_message_session_and_lists_it() {
    let (port, server) = mock_server(vec![text_response("hello")]);
    let sb = Sandbox::new("save", port);
    // The env key is for a local-runtime id, which is local-only by default: allow it explicitly.
    assert!(sb
        .run(&["auth", "policy", "set", "ollama", "any_configured"])
        .status
        .success());
    let out = sb.run_with_key(&["--model", "ollama/m", "exec", "hi"]);
    server.join().unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert_eq!(
        text(&out.stdout).trim(),
        "hello",
        "stdout carries only model text"
    );
    let id = session_id(&out);
    // `policy set` is the only thing that created the (encrypted) vault and its lock.
    let vault = ["../home/credentials.vault", "../home/credentials.lock"];
    sb.assert_only(&[&session_rel(&id), vault[0], vault[1]]);
    assert!(
        !sb.ws().join(".athena").exists(),
        "nothing may be written into the project"
    );
    let raw = fs::read_to_string(sb.ws().join(session_rel(&id))).unwrap();
    assert!(!raw.contains(API_KEY) && !raw.to_lowercase().contains("authorization"));

    let list = sb.run(&["sessions", "list"]);
    assert_eq!(list.status.code(), Some(0));
    assert_eq!(
        text(&list.stdout).trim(),
        format!("{id}  messages=2  modified={}", modified(&sb, &id))
    );
}

#[test]
fn resume_sends_earlier_messages_and_grows_the_session_to_four() {
    let (port, server) = mock_server(vec![text_response("one"), text_response("two")]);
    let sb = Sandbox::new("resume", port);
    let first = sb.run(&["--model", "ollama/m", "exec", "first prompt"]);
    assert_eq!(first.status.code(), Some(0), "{}", text(&first.stderr));
    let id = session_id(&first);
    let flag = format!("--resume={id}");
    let second = sb.run(&["--model", "ollama/m", &flag, "exec", "again"]);
    let bodies = server.join().unwrap();
    assert_eq!(second.status.code(), Some(0), "{}", text(&second.stderr));
    assert!(bodies[1].to_string().contains("first prompt"));
    let sent = bodies[1]["messages"].as_array().unwrap();
    // The system message, then the two earlier messages and the new prompt.
    assert_eq!(sent.len(), 4);
    assert_eq!(sent[0]["role"], "system");
    assert_eq!(sent[3]["content"], "again");
    assert_eq!(session_lines(&sb, &id).len(), 4);
    sb.assert_only(&[&session_rel(&id)]);
}

#[test]
fn bare_resume_continues_the_latest_session() {
    let (port, server) = mock_server(vec![text_response("one"), text_response("two")]);
    let sb = Sandbox::new("latest", port);
    let id = session_id(&sb.run(&["--model", "ollama/m", "exec", "first prompt"]));
    let out = sb.run(&["--model", "ollama/m", "--resume", "exec", "again"]);
    let bodies = server.join().unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert!(bodies[1].to_string().contains("first prompt"));
    assert_eq!(session_lines(&sb, &id).len(), 4);
}

#[test]
fn resume_with_no_sessions_exits_2_and_writes_nothing() {
    let sb = Sandbox::new("nosess", 1);
    for flag in ["--resume", "--resume=ghost"] {
        let out = sb.run(&["--model", "ollama/m", flag, "exec", "again"]);
        assert_eq!(out.status.code(), Some(2), "{}", text(&out.stderr));
    }
    sb.assert_only(&[]);
}

#[test]
fn a_failed_resumed_run_leaves_the_prior_transcript_intact() {
    let (port, server) = mock_server(vec![text_response("one"), write_call()]);
    let sb = Sandbox::new("keep", port);
    let id = session_id(&sb.run(&["--model", "ollama/m", "exec", "first prompt"]));
    let before = fs::read_to_string(sb.ws().join(session_rel(&id))).unwrap();
    let flag = format!("--resume={id}");
    let args = [
        "--model", "ollama/m", "--mode", "manual", &flag, "exec", "write it",
    ];
    let out = sb.run(&args);
    server.join().unwrap();
    assert_eq!(out.status.code(), Some(5), "{}", text(&out.stderr));
    let after = fs::read_to_string(sb.ws().join(session_rel(&id))).unwrap();
    assert_eq!(after, before);
    sb.assert_only(&[&session_rel(&id)]);
}

#[test]
fn a_new_session_that_fails_writes_nothing() {
    let (port, server) = mock_server(vec![write_call()]);
    let sb = Sandbox::new("failnew", port);
    let out = sb.run(&["--model", "ollama/m", "--mode", "manual", "exec", "go"]);
    server.join().unwrap();
    assert_eq!(out.status.code(), Some(5), "{}", text(&out.stderr));
    sb.assert_only(&[]);
}

#[test]
fn json_mode_reports_the_session_as_an_event_on_stdout() {
    let (port, server) = mock_server(vec![text_response("hello")]);
    let sb = Sandbox::new("jsonid", port);
    let out = sb.run(&["--model", "ollama/m", "exec", "--json", "hi"]);
    server.join().unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let stdout = text(&out.stdout);
    let first: Value = serde_json::from_str(stdout.lines().next().unwrap()).unwrap();
    assert_eq!(first["type"], "session");
    let id = first["id"].as_str().unwrap();
    assert!(sb.ws().join(session_rel(id)).exists());
}

#[test]
fn export_prints_json_and_delete_removes_once() {
    let (port, server) = mock_server(vec![text_response("hello")]);
    let sb = Sandbox::new("export", port);
    let id = session_id(&sb.run(&["--model", "ollama/m", "exec", "hi"]));
    server.join().unwrap();

    let export = sb.run(&["sessions", "export", &id]);
    assert_eq!(export.status.code(), Some(0), "{}", text(&export.stderr));
    let value: Value = serde_json::from_str(&text(&export.stdout)).unwrap();
    assert_eq!(value["id"], id.as_str());
    assert_eq!(value["messages"].as_array().unwrap().len(), 2);

    let del = sb.run(&["sessions", "delete", &id]);
    assert_eq!(del.status.code(), Some(0), "{}", text(&del.stderr));
    assert_eq!(text(&del.stdout).trim(), format!("deleted session {id}"));
    assert_eq!(sb.run(&["sessions", "delete", &id]).status.code(), Some(2));
    assert_eq!(sb.run(&["sessions", "export", &id]).status.code(), Some(2));
    sb.assert_only(&[]);
}

#[test]
fn list_in_an_empty_workspace_says_so_and_creates_no_se_dir() {
    let sb = Sandbox::new("empty", 1);
    let out = sb.run(&["sessions", "list"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert_eq!(text(&out.stdout).trim(), "no saved sessions");
    assert!(!sb.ws().join(".athena").exists());
    sb.assert_only(&[]);
}

/// A tool step, then a reply that is not valid stream data.
fn read_then_provider_error() -> Vec<String> {
    vec![
        tool_call_response("read_file", &json!({"path": "missing.txt"})),
        "data: not-json\n\n".to_owned(),
    ]
}

#[test]
fn a_provider_error_after_a_tool_step_saves_the_step_and_can_be_resumed() {
    let mut responses = read_then_provider_error();
    responses.push(text_response("carried on"));
    let (port, server) = mock_server(responses);
    let sb = Sandbox::new("partial", port);
    let out = sb.run(&["--model", "ollama/m", "exec", "go"]);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out.stderr));
    assert!(text(&out.stderr).contains("malformed data"));
    let id = session_id(&out);
    assert_eq!(session_lines(&sb, &id).len(), 3);
    let saved_line = format!(
        "athena: the turn failed; completed steps were saved to session {id}, \
         except any step containing a blocked secret"
    );
    assert!(
        text(&out.stderr).contains(&saved_line),
        "{}",
        text(&out.stderr)
    );
    let flag = format!("--resume={id}");
    let next = sb.run(&["--model", "ollama/m", &flag, "exec", "again"]);
    assert_eq!(next.status.code(), Some(0), "{}", text(&next.stderr));
    let bodies = server.join().unwrap();
    let sent = bodies[2]["messages"].as_array().unwrap();
    let roles: Vec<_> = sent.iter().map(|m| m["role"].as_str().unwrap()).collect();
    assert_eq!(roles, ["system", "user", "assistant", "tool", "user"]);
}

#[test]
fn a_blocked_approval_after_a_tool_step_keeps_the_step_and_exit_code_5() {
    let (port, server) = mock_server(vec![
        tool_call_response("read_file", &json!({"path": "missing.txt"})),
        write_call(),
    ]);
    let sb = Sandbox::new("partial5", port);
    let out = sb.run(&["--model", "ollama/m", "--mode", "manual", "exec", "go"]);
    server.join().unwrap();
    assert_eq!(out.status.code(), Some(5), "{}", text(&out.stderr));
    let id = session_id(&out);
    let saved = session_lines(&sb, &id);
    assert_eq!(saved.len(), 5);
    assert!(saved[4]["content"].as_str().unwrap().starts_with("error:"));
}

#[test]
fn a_failed_progress_save_still_reports_the_original_error() {
    let (port, server) = mock_server(read_then_provider_error());
    let sb = Sandbox::new("nosave", port);
    fs::write(sb.root.join("home").join("sessions"), "not a directory").unwrap();
    let out = sb.run(&["--model", "ollama/m", "exec", "go"]);
    server.join().unwrap();
    let stderr = text(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert!(stderr.contains("malformed data"), "{stderr}");
    assert!(stderr.contains("progress not saved"), "{stderr}");
    assert!(!stderr.contains("steps were saved"), "{stderr}");
}

#[test]
fn a_rejected_request_after_a_tool_step_saves_nothing_and_says_so() {
    let (port, server) = mock_server(vec![
        tool_call_response("read_file", &json!({"path": "missing.txt"})),
        "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_owned(),
    ]);
    let sb = Sandbox::new("rejected", port);
    let out = sb.run(&["--model", "ollama/m", "exec", "go"]);
    server.join().unwrap();
    let stderr = text(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert!(stderr.contains("HTTP 400"), "{stderr}");
    assert!(
        stderr.contains("changes already made to files remain"),
        "{stderr}"
    );
    assert!(!stderr.contains("steps were saved"), "{stderr}");
    sb.assert_only(&[]);
}

#[test]
fn a_long_session_sends_stubs_for_old_tool_output_but_saves_all_of_it() {
    let read = |file: &str| tool_call_response("read_file", &json!({"path": file}));
    let (port, server) = mock_server(vec![
        read("a.txt"),
        read("b.txt"),
        read("missing.txt"),
        text_response("done"),
        text_response("more"),
    ]);
    let sb = Sandbox::new("long", port);
    let (a, b) = ("alpha ".repeat(25_000), "bravo ".repeat(25_000));
    fs::write(sb.ws().join("a.txt"), &a).unwrap();
    fs::write(sb.ws().join("b.txt"), &b).unwrap();
    let out = sb.run(&["--model", "ollama/m", "exec", "go"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let notice = "old tool output is now shortened";
    assert_eq!(
        text(&out.stderr).matches(notice).count(),
        1,
        "{}",
        text(&out.stderr)
    );
    assert!(!text(&out.stdout).contains(notice));
    let id = session_id(&out);
    let flag = format!("--resume={id}");
    let next = sb.run(&["--model", "ollama/m", &flag, "exec", "again"]);
    assert_eq!(next.status.code(), Some(0), "{}", text(&next.stderr));
    let bodies = server.join().unwrap();
    for body in &bodies[2..] {
        let sent = body["messages"].as_array().unwrap();
        assert_eq!(sent[0]["role"], "system");
        let results: Vec<_> = sent.iter().filter(|m| m["role"] == "tool").collect();
        assert!(results[0]["content"]
            .as_str()
            .unwrap()
            .contains("removed to save space"));
        assert_eq!(results[0]["tool_call_id"], "call_1");
        assert_eq!(results[1]["content"], b.as_str());
    }
    let saved = session_lines(&sb, &id);
    let results: Vec<_> = saved.iter().filter(|m| m["role"] == "tool").collect();
    assert_eq!(results[0]["content"], a.as_str());
    assert_eq!(results[1]["content"], b.as_str());
}

#[test]
fn export_escapes_c1_and_bidi_characters_without_changing_the_values() {
    let hostile = "a\u{1b}\u{7f}\u{9b}31m\u{202e}\u{2066}é\n";
    let sb = Sandbox::new("export-escape", 9);
    let dir = sb.root.join("home").join("sessions");
    fs::create_dir_all(&dir).unwrap();
    let message = json!({"role": "assistant", "content": hostile});
    fs::write(dir.join("s1.jsonl"), format!("{message}\n")).unwrap();
    let out = sb.run(&["sessions", "export", "s1"]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    let shown = text(&out.stdout);
    assert!(
        !shown
            .chars()
            .any(|c| c != '\n' && (c.is_control() || matches!(c, '\u{202e}' | '\u{2066}'))),
        "{shown:?}"
    );
    let value: Value = serde_json::from_str(&shown).unwrap();
    assert_eq!(value["messages"][0], message);
}
