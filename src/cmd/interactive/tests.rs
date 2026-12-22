use std::cell::RefCell;
use std::collections::{BTreeMap, VecDeque};
use std::io::Cursor;
use std::path::PathBuf;

use super::*;
use crate::config::{AppPaths, ProviderEntry};
use crate::provider;
use crate::sessions;
use crate::tools;

fn text_turn(text: &str) -> ChatTurn {
    ChatTurn {
        text: text.into(),
        tool_calls: vec![],
        ..ChatTurn::default()
    }
}

fn test_model() -> ActiveModel {
    ActiveModel {
        provider: "ollama".into(),
        model: "m".into(),
        base_url: "http://127.0.0.1:1/v1".into(),
    }
}

fn no_env(_: &str) -> Option<String> {
    None
}

/// A real credential store over `dir` with no stored key: `ollama` resolves to its unauthenticated
/// local route, so scripted chat runs through the policy path without a network.
struct Rig {
    paths: AppPaths,
    http: provider::Agents,
    env: fn(&str) -> Option<String>,
}

impl Rig {
    fn new(dir: &std::path::Path) -> Self {
        Self {
            paths: AppPaths {
                athena_home: dir.to_path_buf(),
                config_file: dir.join("config.toml"),
                sessions_dir: dir.join("s"),
            },
            http: provider::Agents::new(5),
            env: no_env,
        }
    }

    fn connect(&self) -> Connect<'_> {
        let mut providers = BTreeMap::new();
        providers.insert(
            "ollama".to_owned(),
            ProviderEntry {
                base_url: "http://127.0.0.1:1/v1".to_owned(),
                device_url: None,
                token_url: None,
            },
        );
        Connect {
            providers,
            paths: &self.paths,
            http: &self.http,
            env: &self.env,
            session_keys: BTreeMap::new(),
            subscription: None,
        }
    }
}

/// The decrypted credential vault as JSON text, `None` without one. Also proves that the file
/// itself shows no stored key.
fn stored_credentials(home: &std::path::Path) -> Option<String> {
    let raw = std::fs::read_to_string(home.join("credentials.vault")).ok()?;
    let paths = crate::config::AppPaths {
        athena_home: home.to_path_buf(),
        config_file: home.join("config.toml"),
        sessions_dir: home.join("s"),
    };
    let map = crate::credentials::load_credentials(&paths).unwrap();
    // Base64 has no '-', so these cannot match by chance.
    assert!(map
        .values()
        .all(|k| !k.contains('-') || !raw.contains(k.as_str())));
    assert!(!home.join("credentials.json").exists());
    Some(serde_json::to_string(&map).unwrap())
}

struct Fixture {
    dir: PathBuf,
    rig: Rig,
}

impl Fixture {
    fn new(label: &str) -> Self {
        static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("athena-int-{}-{n}-{label}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let rig = Rig::new(&dir);
        Self { dir, rig }
    }
    fn saved(&self) -> Vec<Value> {
        sessions::load_session(&self.dir, "s1").unwrap_or_default()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

struct Out {
    result: Result<(), AppError>,
    stdout: String,
    stderr: String,
    chat_calls: usize,
    modes: Vec<WorkMode>,
    saved: Vec<Value>,
}

/// Drives the loop with scripted `input`, scripted chat results and a tool that records the mode.
fn drive(input: &str, turns: Vec<Result<ChatTurn, AppError>>, mode: WorkMode) -> Out {
    let fx = Fixture::new("drive");
    let broker = CredentialBroker::new();
    let settings = Settings {
        broker: &broker,
        root: &fx.dir,
        mode,
        max_turns: 4,
        dir: &fx.dir,
        id: "s1",
        prior: Vec::new(),
        cancel: &CancelFlag::new(),
        connect: Some(fx.rig.connect()),
        model: Some(test_model()),
    };
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let script = RefCell::new(VecDeque::from(turns));
    let modes = RefCell::new(Vec::new());
    let calls = RefCell::new(0);
    let result = run_loop(
        &mut Cursor::new(input.as_bytes().to_vec()),
        &mut out,
        &mut err,
        settings,
        |_, _, on_delta| {
            *calls.borrow_mut() += 1;
            let turn = script.borrow_mut().pop_front().expect("scripted turn")?;
            on_delta(&turn.text)?;
            Ok(turn)
        },
        |ctx, _| {
            modes.borrow_mut().push(ctx.mode);
            Ok("ok".into())
        },
    );
    Out {
        result,
        stdout: String::from_utf8(out).unwrap(),
        stderr: String::from_utf8(err).unwrap(),
        chat_calls: calls.into_inner(),
        modes: modes.into_inner(),
        saved: fx.saved(),
    }
}

fn say(text: &str) -> Result<ChatTurn, AppError> {
    Ok(text_turn(text))
}

fn tool_then_text(name: &str, args: &str) -> Vec<Result<ChatTurn, AppError>> {
    let call = ToolCall {
        id: "c1".into(),
        name: name.into(),
        arguments: args.into(),
    };
    vec![
        Ok(ChatTurn {
            text: String::new(),
            tool_calls: vec![call],
            ..ChatTurn::default()
        }),
        say("done"),
    ]
}

#[test]
fn blank_and_whitespace_lines_make_no_model_call() {
    let o = drive("\n   \n\t\n/exit\n", vec![], WorkMode::Auto);
    assert!(o.result.is_ok());
    assert_eq!(o.chat_calls, 0);
    assert!(o.saved.is_empty());
}

#[test]
fn exit_quit_and_eof_all_save_and_return_ok() {
    for tail in ["/exit\n", "/quit\n", ""] {
        let o = drive(&format!("hi\n{tail}"), vec![say("yo")], WorkMode::Auto);
        assert!(o.result.is_ok(), "{tail:?}");
        assert_eq!(o.saved.len(), 2, "{tail:?}");
        assert_eq!(o.stdout, "yo\n");
    }
}

#[test]
fn eof_without_trailing_newline_still_exits() {
    let o = drive("/session", vec![], WorkMode::Auto);
    assert!(o.result.is_ok());
    assert_eq!(o.stdout, "s1\n");
}

#[test]
fn mode_command_changes_mode_for_next_turn_and_bad_value_keeps_it() {
    let mut turns = tool_then_text("read_file", "{}");
    turns.extend(tool_then_text("read_file", "{}"));
    let o = drive(
        "/mode plan\nA\n/mode bogus\n/mode\n/mode PLAN\nB\n",
        turns,
        WorkMode::Auto,
    );
    assert!(o.result.is_ok());
    assert_eq!(o.modes, vec![WorkMode::Plan, WorkMode::Plan]);
    assert_eq!(o.stderr.matches("mode").count(), 3, "{}", o.stderr);
}

#[test]
fn session_command_prints_id_on_stdout() {
    let o = drive("/session\n", vec![], WorkMode::Auto);
    assert_eq!(o.stdout, "s1\n");
}

#[test]
fn unknown_slash_command_reports_on_stderr_without_model_call() {
    let o = drive("/nope\n", vec![], WorkMode::Auto);
    assert!(o.stderr.contains("unknown command"));
    assert_eq!(o.chat_calls, 0);
    assert!(o.stdout.is_empty());
}

#[test]
fn a_skipped_agents_md_is_reported_once_per_session() {
    let fx = Fixture::new("agentsonce");
    std::fs::write(fx.dir.join("AGENTS.md"), [0xff]).unwrap();
    let broker = CredentialBroker::new();
    let settings = Settings {
        broker: &broker,
        root: &fx.dir,
        mode: WorkMode::Manual,
        max_turns: 4,
        dir: &fx.dir,
        id: "s1",
        prior: Vec::new(),
        cancel: &CancelFlag::new(),
        connect: Some(fx.rig.connect()),
        model: Some(test_model()),
    };
    // The containment check needs the canonical root that `run` passes in.
    let root = fx.dir.canonicalize().unwrap();
    let settings = Settings {
        root: &root,
        ..settings
    };
    let (mut out, mut err) = (Vec::new(), Vec::new());
    run_loop(
        &mut Cursor::new(b"one\ntwo\n".to_vec()),
        &mut out,
        &mut err,
        settings,
        |_, _, _| Ok(text_turn("ok")),
        |_, _| Ok("ok".into()),
    )
    .unwrap();
    let err = String::from_utf8(err).unwrap();
    assert_eq!(err.matches("AGENTS.md left out").count(), 1, "{err}");
}

#[test]
fn each_turn_sends_a_system_prompt_for_the_current_mode_and_never_saves_it() {
    let fx = Fixture::new("system");
    let broker = CredentialBroker::new();
    let settings = Settings {
        broker: &broker,
        root: &fx.dir,
        mode: WorkMode::Manual,
        max_turns: 4,
        dir: &fx.dir,
        id: "s1",
        prior: Vec::new(),
        cancel: &CancelFlag::new(),
        connect: Some(fx.rig.connect()),
        model: Some(test_model()),
    };
    let sent = RefCell::new(Vec::new());
    let (mut out, mut err) = (Vec::new(), Vec::new());
    run_loop(
        &mut Cursor::new(b"one\n/mode plan\ntwo\n".to_vec()),
        &mut out,
        &mut err,
        settings,
        |_, messages, _| {
            sent.borrow_mut().push(messages.clone());
            Ok(text_turn("ok"))
        },
        |_, _| Ok("ok".into()),
    )
    .unwrap();
    let sent = sent.into_inner();
    assert_eq!(sent.len(), 2);
    for (request, mode) in sent.iter().zip(["Mode: manual", "Mode: plan"]) {
        assert_eq!(request[0]["role"], "system");
        let system = request[0]["content"].as_str().unwrap();
        assert!(system.contains(mode) && system.contains("Tool rules"));
    }
    assert_eq!(sent[1].as_array().unwrap().len(), 4);
    assert_eq!(fx.saved().len(), 4);
    assert!(fx.saved().iter().all(|m| m["role"] != "system"));
}

#[test]
fn two_turns_persist_four_messages() {
    let o = drive("one\ntwo\n", vec![say("a"), say("b")], WorkMode::Auto);
    let roles: Vec<&str> = o
        .saved
        .iter()
        .map(|m| m["role"].as_str().unwrap())
        .collect();
    assert_eq!(roles, ["user", "assistant", "user", "assistant"]);
}

#[test]
fn failed_turn_keeps_saved_transcript_and_loop_continues() {
    let boom = Err(AppError::Runtime("boom".into()));
    let o = drive(
        "one\ntwo\nthree\n",
        vec![say("a"), boom, say("c")],
        WorkMode::Auto,
    );
    assert!(o.result.is_ok());
    assert!(o.stderr.contains("boom"));
    let texts: Vec<&str> = o
        .saved
        .iter()
        .filter_map(|m| m["content"].as_str())
        .collect();
    assert_eq!(texts, ["one", "a", "three", "c"]);
}

#[test]
fn exhausted_turns_save_the_completed_turns_and_the_session_continues() {
    let tool_request = || {
        Ok(ChatTurn {
            text: String::new(),
            tool_calls: vec![ToolCall {
                id: "c".into(),
                name: "read_file".into(),
                arguments: "{}".into(),
            }],
            ..ChatTurn::default()
        })
    };
    // max_turns is 4 in `drive`: every turn asks for a tool, so the fourth is the exhausted one.
    let o = drive(
        "one\n",
        vec![
            tool_request(),
            tool_request(),
            tool_request(),
            tool_request(),
        ],
        WorkMode::Auto,
    );
    assert!(o.result.is_ok(), "the session survives the turn limit");
    assert!(o.stderr.contains("turn limit reached"), "{}", o.stderr);
    let roles: Vec<&str> = o
        .saved
        .iter()
        .map(|m| m["role"].as_str().unwrap())
        .collect();
    assert_eq!(
        roles,
        [
            "user",
            "assistant",
            "tool",
            "assistant",
            "tool",
            "assistant",
            "tool"
        ],
        "the three completed turns are saved; the unanswered fourth request is not"
    );
}

#[test]
fn broken_pipe_ends_the_loop_with_that_error() {
    let o = drive(
        "one\ntwo\n",
        vec![Err(AppError::BrokenPipe)],
        WorkMode::Auto,
    );
    assert!(matches!(o.result, Err(AppError::BrokenPipe)));
}

#[test]
fn manual_approval_reads_the_shared_reader() {
    let fx = Fixture::new("approval");
    let root = fx.dir.canonicalize().unwrap();
    // The credential home is protected from tool writes, so it must not be the work root.
    let home_rig = Rig::new(&fx.dir.join("home"));
    let broker = CredentialBroker::new();
    let settings = Settings {
        broker: &broker,
        root: &root,
        mode: WorkMode::Manual,
        max_turns: 4,
        dir: &fx.dir,
        id: "s1",
        prior: Vec::new(),
        cancel: &CancelFlag::new(),
        connect: Some(home_rig.connect()),
        model: Some(test_model()),
    };
    let script = RefCell::new(VecDeque::from(tool_then_text(
        "write_file",
        r#"{"path":"f.txt","content":"x"}"#,
    )));
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let result = run_loop(
        &mut Cursor::new(b"go\ny\n/exit\n".to_vec()),
        &mut out,
        &mut err,
        settings,
        |_, _, _| script.borrow_mut().pop_front().unwrap(),
        tools::execute,
    );
    assert!(result.is_ok());
    assert_eq!(std::fs::read_to_string(root.join("f.txt")).unwrap(), "x");
    assert!(String::from_utf8(err).unwrap().contains("[y/N]"));
    assert!(script.borrow().is_empty(), "the `y` was not a user line");
}

/// Runs one chat turn whose model streams `streamed` and then fails with `fail()`.
fn stream_then_fail(streamed: &str, fail: fn() -> AppError) -> Out {
    let fx = Fixture::new("fresh-line");
    let broker = CredentialBroker::new();
    let settings = Settings {
        broker: &broker,
        root: &fx.dir,
        mode: WorkMode::Auto,
        max_turns: 4,
        dir: &fx.dir,
        id: "s1",
        prior: Vec::new(),
        cancel: &CancelFlag::new(),
        connect: Some(fx.rig.connect()),
        model: Some(test_model()),
    };
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let result = run_loop(
        &mut Cursor::new(
            b"hi
/exit
"
            .to_vec(),
        ),
        &mut out,
        &mut err,
        settings,
        |_, _, on_delta| {
            on_delta(streamed)?;
            Err(fail())
        },
        |_, _| Ok("ok".into()),
    );
    Out {
        result,
        stdout: String::from_utf8(out).unwrap(),
        stderr: String::from_utf8(err).unwrap(),
        chat_calls: 0,
        modes: Vec::new(),
        saved: Vec::new(),
    }
}

#[test]
fn cancelled_stream_ends_the_unterminated_stdout_line_on_stderr() {
    let r = stream_then_fail("partial", || AppError::Cancelled);
    assert!(matches!(r.result, Err(AppError::Cancelled)));
    assert_eq!(r.stdout, "partial");
    assert_eq!(
        r.stderr,
        "
",
        "main prints the error after this newline"
    );
}

#[test]
fn runtime_error_after_unterminated_stream_starts_on_a_fresh_line() {
    let r = stream_then_fail("partial", || AppError::Runtime("boom".into()));
    assert_eq!(r.stdout, "partial");
    assert!(
        r.stderr.starts_with(
            "
athena: boom
"
        ),
        "{:?}",
        r.stderr
    );
}

#[test]
fn error_after_a_terminated_stream_adds_no_extra_newline() {
    let r = stream_then_fail(
        "done
",
        || AppError::Runtime("boom".into()),
    );
    assert!(
        r.stderr.starts_with(
            "athena: boom
"
        ),
        "{:?}",
        r.stderr
    );
    let c = stream_then_fail(
        "done
",
        || AppError::Cancelled,
    );
    assert_eq!(c.stderr, "");
}

#[test]
fn pre_cancelled_loop_reads_no_input_and_makes_no_model_call() {
    let fx = Fixture::new("cancel");
    let cancel = CancelFlag::new();
    cancel.cancel();
    let broker = CredentialBroker::new();
    let settings = Settings {
        broker: &broker,
        root: &fx.dir,
        mode: WorkMode::Auto,
        max_turns: 4,
        dir: &fx.dir,
        id: "s1",
        prior: Vec::new(),
        cancel: &cancel,
        connect: Some(fx.rig.connect()),
        model: Some(test_model()),
    };
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let mut input = Cursor::new(
        b"hello
"
        .to_vec(),
    );
    let calls = RefCell::new(0);
    let result = run_loop(
        &mut input,
        &mut out,
        &mut err,
        settings,
        |_, _, _| {
            *calls.borrow_mut() += 1;
            say("x")
        },
        |_, _| Ok("ok".into()),
    );
    assert!(matches!(result, Err(AppError::Cancelled)));
    assert_eq!(input.position(), 0, "no input consumed");
    assert_eq!(*calls.borrow(), 0);
    assert!(fx.saved().is_empty());
}

#[test]
fn cancel_during_a_blocking_read_stops_before_the_turn_and_keeps_the_saved_transcript() {
    let fx = Fixture::new("cancel-read");
    let cancel = CancelFlag::new();
    let broker = CredentialBroker::new();
    let settings = Settings {
        broker: &broker,
        root: &fx.dir,
        mode: WorkMode::Auto,
        max_turns: 4,
        dir: &fx.dir,
        id: "s1",
        prior: Vec::new(),
        cancel: &cancel,
        connect: Some(fx.rig.connect()),
        model: Some(test_model()),
    };
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let calls = RefCell::new(0);
    let result = run_loop(
        &mut Cursor::new(
            b"one
two
"
            .to_vec(),
        ),
        &mut out,
        &mut err,
        settings,
        |_, _, on_delta| {
            *calls.borrow_mut() += 1;
            cancel.cancel(); // Ctrl+C arrives while the next line is awaited
            on_delta("a")?;
            say("a")
        },
        |_, _| Ok("ok".into()),
    );
    assert!(matches!(result, Err(AppError::Cancelled)), "{result:?}");
    assert_eq!(*calls.borrow(), 1);
    assert!(fx.saved().is_empty(), "the cancelled turn is not saved");
}

#[test]
fn cancel_while_the_reader_is_blocked_returns_cancelled_within_a_second() {
    let fx = Fixture::new("cancel-blocked");
    let cancel = CancelFlag::new();
    let broker = CredentialBroker::new();
    let settings = Settings {
        broker: &broker,
        root: &fx.dir,
        mode: WorkMode::Auto,
        max_turns: 4,
        dir: &fx.dir,
        id: "s1",
        prior: Vec::new(),
        cancel: &cancel,
        connect: Some(fx.rig.connect()),
        model: Some(test_model()),
    };
    // Nothing ever answers the read request: the reader blocks like an idle terminal.
    let (want_tx, _want_rx) = std::sync::mpsc::channel();
    let (_lines_tx, lines_rx) = std::sync::mpsc::channel();
    let mut reader = super::reader::ChannelReader::new(want_tx, lines_rx, &cancel);
    let flag = cancel.clone();
    let ctrl_c = std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(200));
        flag.cancel();
    });
    let started = std::time::Instant::now();
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let result = run_loop(
        &mut reader,
        &mut out,
        &mut err,
        settings,
        |_, _, _| unreachable!("no turn runs"),
        |_, _| unreachable!("no tool runs"),
    );
    ctrl_c.join().unwrap();
    assert!(matches!(result, Err(AppError::Cancelled)), "{result:?}");
    assert!(started.elapsed() < std::time::Duration::from_secs(1));
}

#[test]
fn pump_lines_sends_one_line_per_request_and_closes_at_eof() {
    let (want_tx, want_rx) = std::sync::mpsc::channel();
    let (lines_tx, lines_rx) = std::sync::mpsc::channel();
    let pump = std::thread::spawn(move || {
        let input = std::io::BufReader::new(Cursor::new(b"one\ntwo".to_vec()));
        super::reader::pump_lines(input, want_rx, lines_tx)
    });
    for expected in ["one\n", "two"] {
        want_tx.send(super::reader::Request::Line).unwrap();
        assert_eq!(lines_rx.recv().unwrap(), expected);
    }
    want_tx.send(super::reader::Request::Line).unwrap();
    assert!(lines_rx.recv().is_err(), "EOF closes the channel");
    pump.join().unwrap();
}

mod connect_tests {
    use super::*;
    use crate::cmd::interactive::mock::{Beh, Mock};
    use crate::config::{AppPaths, ProviderEntry};
    use std::collections::BTreeMap;
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::thread::JoinHandle;
    use std::time::{Duration, Instant};

    fn accept_within(listener: &TcpListener, wait: Duration) -> std::io::Result<TcpStream> {
        use std::io::{Error, ErrorKind};
        listener.set_nonblocking(true)?;
        let deadline = Instant::now() + wait;
        loop {
            match listener.accept() {
                Ok((conn, _)) => {
                    conn.set_nonblocking(false)?;
                    return Ok(conn);
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    if Instant::now() >= deadline {
                        return Err(Error::new(ErrorKind::TimedOut, "accept timed out"));
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(e) => return Err(e),
            }
        }
    }

    pub(super) fn reply(status: &str, body: &str) -> String {
        format!(
            "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    }

    /// One scripted response per connection on 127.0.0.1; yields the request heads.
    pub(super) fn serve(responses: Vec<String>) -> (String, JoinHandle<Vec<String>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!(
            "http://127.0.0.1:{}/v1",
            listener.local_addr().unwrap().port()
        );
        let handle = std::thread::spawn(move || {
            let mut heads = Vec::new();
            for response in responses {
                let mut conn = accept_within(&listener, Duration::from_secs(10))
                    .expect("mock server: no connection within 10s");
                let (mut head, mut byte) = (Vec::new(), [0u8; 1]);
                while !head.ends_with(b"\r\n\r\n") {
                    conn.read_exact(&mut byte).unwrap();
                    head.push(byte[0]);
                }
                let text = String::from_utf8_lossy(&head).to_ascii_lowercase();
                let len: usize = text
                    .lines()
                    .find_map(|l| l.strip_prefix("content-length:"))
                    .and_then(|v| v.trim().parse().ok())
                    .unwrap_or(0);
                let mut body = vec![0u8; len];
                conn.read_exact(&mut body).unwrap();
                conn.write_all(response.as_bytes()).unwrap();
                heads.push(format!(
                    "{}{}",
                    String::from_utf8_lossy(&head),
                    String::from_utf8_lossy(&body)
                ));
            }
            heads
        });
        (base, handle)
    }

    pub(super) struct Run {
        pub(super) stdout: String,
        pub(super) stderr: String,
        pub(super) chat_calls: usize,
        home: PathBuf,
        _fx: Fixture,
    }

    impl Run {
        pub(super) fn creds(&self) -> Option<String> {
            crate::cmd::interactive::tests::stored_credentials(&self.home)
        }
        fn config(&self) -> Option<String> {
            std::fs::read_to_string(self.home.join("config.toml")).ok()
        }
        /// The OAuth session stored for `provider`'s default account, if any.
        pub(super) fn oauth(
            &self,
            provider: &str,
        ) -> Option<crate::credentials::oauth::StoredSession> {
            let paths = AppPaths {
                athena_home: self.home.clone(),
                config_file: self.home.join("config.toml"),
                sessions_dir: self.home.join("s"),
            };
            let id = crate::auth::AuthProviderId::new(provider).unwrap();
            crate::credentials::oauth::load_session(&paths, &id, &crate::auth::AccountId::default())
                .unwrap()
        }
    }

    pub(super) fn connect_run(input: &str, providers: BTreeMap<String, ProviderEntry>) -> Run {
        connect_run_with(input, providers, |_| {})
    }

    fn connect_run_with(
        input: &str,
        providers: BTreeMap<String, ProviderEntry>,
        seed: impl FnOnce(&AppPaths),
    ) -> Run {
        session(input, providers, seed, &|_| None, None)
    }

    /// Runs the loop with a real chat call (so a mock sees the model and key) and counts calls.
    fn session(
        input: &str,
        providers: BTreeMap<String, ProviderEntry>,
        seed: impl FnOnce(&AppPaths),
        env: &dyn Fn(&str) -> Option<String>,
        model: Option<ActiveModel>,
    ) -> Run {
        let fx = Fixture::new("connect");
        let home = fx.dir.join("home");
        let paths = AppPaths {
            athena_home: home.clone(),
            config_file: home.join("config.toml"),
            sessions_dir: fx.dir.clone(),
        };
        std::fs::create_dir_all(&home).unwrap();
        seed(&paths);
        let http = provider::Agents::new(5);
        let broker = CredentialBroker::new();
        let settings = Settings {
            broker: &broker,
            root: &fx.dir,
            mode: WorkMode::Auto,
            max_turns: 4,
            dir: &fx.dir,
            id: "s1",
            prior: Vec::new(),
            cancel: &CancelFlag::new(),
            model,
            connect: Some(Connect {
                providers,
                paths: &paths,
                http: &http,
                env,
                session_keys: BTreeMap::new(),
                subscription: None,
            }),
        };
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let calls = RefCell::new(0);
        run_loop(
            &mut Cursor::new(input.as_bytes().to_vec()),
            &mut out,
            &mut err,
            settings,
            |t, messages, on_delta| {
                *calls.borrow_mut() += 1;
                let (url, model) = (&t.active.base_url, &t.active.model);
                provider::stream_chat_with(
                    &http.route(&t.active.provider, url).unwrap(),
                    t.key,
                    model,
                    messages,
                    None,
                    on_delta,
                )
            },
            |_, _| Ok(String::new()),
        )
        .unwrap();
        Run {
            stdout: String::from_utf8(out).unwrap(),
            stderr: String::from_utf8(err).unwrap(),
            chat_calls: calls.into_inner(),
            home,
            _fx: fx,
        }
    }

    pub(super) fn override_groq(base: &str) -> BTreeMap<String, ProviderEntry> {
        let entry = ProviderEntry {
            base_url: base.into(),
            device_url: None,
            token_url: None,
        };
        BTreeMap::from([("ollama".to_owned(), entry)])
    }

    static TWO: [(&str, Beh); 2] = [("m1", Beh::Good), ("m2", Beh::Good)];

    /// The chat turns (streamed requests) a mock saw; probes are not streamed.
    fn chat_heads(mock: &Mock) -> Vec<String> {
        let all = mock.heads();
        all.into_iter()
            .filter(|h| h.contains("\"stream\":true"))
            .collect()
    }

    fn active_at(mock: &Mock, model: &str) -> ActiveModel {
        ActiveModel {
            provider: "ollama".into(),
            model: model.into(),
            base_url: mock.base.clone(),
        }
    }

    fn ollama_at(mock: &Mock) -> BTreeMap<String, ProviderEntry> {
        override_groq(&mock.base)
    }

    #[test]
    fn builtin_providers_have_no_url_prompt() {
        // A blank key on an https built-in ends the flow before any network call.
        let r = connect_run("/connect\ngroq\n\n/exit\n", BTreeMap::new());
        assert!(!r.stderr.contains("base_url"), "{}", r.stderr);
        assert!(r.stderr.contains("an API key is required"), "{}", r.stderr);
    }

    #[test]
    fn the_menu_lists_every_builtin_provider_including_cloudflare() {
        let r = connect_run("/connect\n\n/exit\n", BTreeMap::new());
        for name in ["cloudflare", "mistral", "ollama", "xai", "zhipu"] {
            assert!(
                r.stdout.contains(&format!("] {name} (not connected)")),
                "{}",
                r.stdout
            );
        }
    }

    #[test]
    fn connect_by_number_then_name_verifies_saves_and_shows_a_fingerprint() {
        let mock = Mock::start(&TWO);
        let input = "/connect\n13\nsk-one\n/connect\nollama\n1\nsk-two\n/session\n/exit\n";
        let r = connect_run(input, ollama_at(&mock));
        let heads = mock.heads();
        assert!(heads[0]
            .to_lowercase()
            .contains("authorization: bearer sk-one"));
        assert!(
            r.stdout.contains("[13] ollama (not connected)"),
            "{}",
            r.stdout
        );
        assert_eq!(
            r.stdout
                .matches("connected ollama (1 models verified")
                .count(),
            2
        );
        assert!(r.stdout.contains("[13] ollama (connected: stored)"));
        // ollama's default policy is local_only, which forbids a stored API key: no fingerprint.
        assert!(!r.stdout.contains("ollama credential fp-"), "{}", r.stdout);
        assert!(r.creds().unwrap().contains("sk-two"));
        assert!(!r.stdout.contains("sk-") && !r.stderr.contains("sk-"));
        assert!(r.stdout.trim_end().ends_with("s1"), "{}", r.stdout);
    }

    #[test]
    fn connect_with_401_saves_nothing_and_loop_continues() {
        let (base, handle) = serve(vec![reply("401 Unauthorized", "{}")]);
        let r = connect_run(
            "/connect\nollama\nbad\n/session\n/exit\n",
            override_groq(&base),
        );
        handle.join().unwrap();
        assert!(r.creds().is_none());
        assert!(r.stderr.contains("could not verify"), "{}", r.stderr);
        assert!(r.stderr.contains("401"), "{}", r.stderr);
        assert!(!r.stderr.contains("bad"), "{}", r.stderr);
        assert!(!r.stdout.contains("connected ollama ("));
        assert!(r.stdout.trim_end().ends_with("s1"));
    }

    #[test]
    fn a_rejecting_key_saves_nothing_and_names_only_the_fixed_code() {
        static REFUSED: [(&str, Beh); 2] = [
            ("m1", Beh::Status(403, "SECRETBODY forbidden")),
            ("m2", Beh::Status(403, "SECRETBODY forbidden")),
        ];
        let mock = Mock::start(&REFUSED);
        let r = session(
            "/connect
ollama
bad
/exit
",
            ollama_at(&mock),
            |_| {},
            &|_| None,
            Some(active_at(&mock, "m1")),
        );
        assert!(r.creds().is_none() && r.config().is_none());
        assert!(r.stderr.contains("AuthRejected"), "{}", r.stderr);
        assert!(!r.stderr.contains("SECRETBODY") && !r.stderr.contains("bad"));
        let probes = mock
            .heads()
            .iter()
            .filter(|h| h.starts_with("POST"))
            .count();
        assert!(probes <= 2, "stopped after the first replies: {probes}");
    }

    #[test]
    fn a_first_connect_with_no_active_model_probes_and_saves_nothing_on_a_401() {
        static UNAUTH: [(&str, Beh); 2] = [
            ("m1", Beh::Status(401, "SECRETBODY unauthorized")),
            ("m2", Beh::Status(401, "SECRETBODY unauthorized")),
        ];
        let mock = Mock::start(&UNAUTH);
        let r = connect_run(
            "/connect
ollama
bad
/exit
",
            ollama_at(&mock),
        );
        assert!(r.creds().is_none() && r.config().is_none(), "{}", r.stderr);
        assert!(
            !r.home.join("catalog_cache.json").exists(),
            "no cache entry may be written"
        );
        assert!(r.stderr.contains("AuthRejected"), "{}", r.stderr);
        assert!(r.stderr.contains("nothing was saved"), "{}", r.stderr);
        assert!(!r.stderr.contains("SECRETBODY") && !r.stderr.contains("bad"));
    }

    #[test]
    fn a_first_connect_with_no_active_model_and_a_valid_probe_saves() {
        let mock = Mock::start(&TWO);
        let r = connect_run(
            "/connect
ollama
sk-good
/exit
",
            ollama_at(&mock),
        );
        assert!(r.creds().unwrap().contains("sk-good"), "{}", r.stderr);
        assert!(
            r.stdout.contains("connected ollama (1 models verified"),
            "{}",
            r.stdout
        );
    }

    #[test]
    fn a_working_listing_saves_the_key_even_when_no_model_verifies() {
        static NONE: [(&str, Beh); 3] = [
            ("m1", Beh::Status(429, "SECRETBODY slow down")),
            ("m2", Beh::Disguised("SECRETBODY oops")),
            ("m3", Beh::Status(404, "SECRETBODY gone")),
        ];
        let mock = Mock::start(&NONE);
        let r = session(
            "/connect
ollama
sk-test-PLANTED-0001
/exit
",
            ollama_at(&mock),
            |_| {},
            &|_| None,
            Some(active_at(&mock, "m1")),
        );
        assert!(r.creds().is_some(), "{}", r.stderr);
        assert!(
            r.stdout.contains("connected ollama (0 models verified"),
            "{}",
            r.stdout
        );
        assert!(
            r.stderr
                .contains("no model verified yet (Degraded: 1, Unverified: 2)"),
            "{}",
            r.stderr
        );
        let shown = format!("{}{}", r.stdout, r.stderr);
        assert!(!shown.contains("SECRETBODY") && !shown.contains("PLANTED"));
    }

    #[test]
    fn connect_custom_saves_provider_only_after_verifying() {
        let mock = Mock::start(&TWO);
        let input = format!(
            "/connect\ncustom\nlmstudio\n{}\n\n\nk-1\n/exit\n",
            mock.base
        );
        let r = connect_run(&input, BTreeMap::new());
        let config = r.config().unwrap();
        assert!(
            config.contains("[providers.lmstudio]") && config.contains(&mock.base),
            "{config}"
        );
        assert!(r.stdout.contains("connected lmstudio (1 models verified"));
        assert!(r.creds().unwrap().contains("k-1"));
        assert!(mock
            .heads()
            .iter()
            .all(|h| h.starts_with("GET") || h.starts_with("POST")));
    }

    #[test]
    fn a_failed_custom_connect_writes_no_config_and_no_credential() {
        let (base, handle) = serve(vec![reply("401 Unauthorized", "{}")]);
        let input = format!("/connect\ncustom\nlmstudio\n{base}\n\n\nbad\n/exit\n");
        let r = connect_run(&input, BTreeMap::new());
        handle.join().unwrap();
        assert!(r.config().is_none() && r.creds().is_none(), "{}", r.stderr);
        assert!(r.stderr.contains("nothing was saved"), "{}", r.stderr);
    }

    #[test]
    fn a_mixed_case_custom_id_is_saved_in_its_lowercase_form() {
        let (base, handle) = serve(vec![reply("200 OK", r#"{"data":[{"id":"m1"}]}"#)]);
        let input = format!(
            "/connect
custom
MyLocal
{base}



/exit
"
        );
        let r = connect_run(&input, BTreeMap::new());
        handle.join().unwrap();
        let config = r.config().unwrap_or_default();
        assert!(
            config.contains("[providers.mylocal]"),
            "{config}
{}",
            r.stderr
        );
        assert!(!config.contains("MyLocal"), "{config}");
    }

    #[test]
    fn connect_refuses_a_loopback_base_url_for_a_non_local_provider_before_any_request() {
        let input = "/connect\ncustom\nopenai\nhttp://127.0.0.1:9/v1\n/session\n/exit\n";
        let r = connect_run(input, BTreeMap::new());
        assert!(r.config().is_none() && r.creds().is_none());
        assert!(r.stderr.contains("not allowed"), "{}", r.stderr);
        assert!(!r.stderr.contains("127.0.0.1"), "{}", r.stderr);
    }

    #[test]
    fn connect_custom_with_insecure_base_url_writes_nothing() {
        let input = "/connect\ncustom\nlmstudio\nhttp://api.example.com/v1\n/session\n/exit\n";
        let r = connect_run(input, BTreeMap::new());
        assert!(r.config().is_none() && r.creds().is_none());
        assert!(r.stderr.contains("invalid base_url"));
        assert!(r.stdout.trim_end().ends_with("s1"));
    }

    #[test]
    fn cloudflare_asks_for_an_account_id_and_rejects_path_injection_before_any_request() {
        for bad in ["../../etc", "abc/def", "short"] {
            let r = connect_run(
                &format!("/connect\ncloudflare\n{bad}\n/session\n/exit\n"),
                BTreeMap::new(),
            );
            assert!(r.stderr.contains("invalid account id"), "{}", r.stderr);
            assert!(r.config().is_none() && r.creds().is_none());
            assert!(r.stdout.trim_end().ends_with("s1"));
        }
        let ok = "0123456789abcdef0123456789abcdef";
        let r = connect_run(
            &format!("/connect\ncloudflare\n{ok}\n\n/exit\n"),
            BTreeMap::new(),
        );
        assert!(r.stderr.contains("an API key is required"), "{}", r.stderr);
        assert!(r.config().is_none(), "nothing persists before verification");
    }

    #[test]
    fn connect_custom_device_and_token_urls_are_saved_and_parse_on_load() {
        use crate::config::Config;
        use clap::Parser;
        let mock = Mock::start(&TWO);
        let base = &mock.base;
        let input =
            format!("/connect\ncustom\nlmstudio\n{base}\n{base}/d\n{base}/t\n1\nk\n/exit\n");
        let r = connect_run(&input, BTreeMap::new());
        let cli = crate::cli::Cli::try_parse_from(["athena"]).unwrap();
        let path = std::path::Path::new("/x/config.toml");
        let loaded = Config::load_with(&cli, None, &|_| None, path, Ok(r.config().unwrap()));
        let entry = &loaded.unwrap().1.providers["lmstudio"];
        assert_eq!(
            entry.device_url.as_deref(),
            Some(format!("{base}/d").as_str())
        );
        assert_eq!(
            entry.token_url.as_deref(),
            Some(format!("{base}/t").as_str())
        );
    }

    #[test]
    fn connect_custom_invalid_token_url_saves_nothing() {
        let input = "/connect\ncustom\nlmstudio\nhttps://a.example/v1\nhttps://a.example/d\nhttp://evil.example/t\n/session\n/exit\n";
        let r = connect_run(input, BTreeMap::new());
        assert!(r.config().is_none() && r.creds().is_none());
        assert!(r.stderr.contains("invalid token_url"), "{}", r.stderr);
        assert!(r.stdout.trim_end().ends_with("s1"));
    }

    #[test]
    fn a_connect_that_changes_the_active_endpoint_is_used_by_the_next_turn() {
        let mock = Mock::start(&TWO);
        let stale = ActiveModel {
            provider: "lmstudio".into(),
            model: "m1".into(),
            base_url: "http://127.0.0.1:1/v1".into(),
        };
        let input = format!(
            "/connect\ncustom\nlmstudio\n{}\n\n\nsk-new\nhello\n/exit\n",
            mock.base
        );
        let seed = crate::auth::tests_policy::any_for_local_ids;
        let r = session(&input, BTreeMap::new(), seed, &|_| None, Some(stale));
        assert_eq!(chat_heads(&mock).len(), 1, "{}", r.stderr);
        assert!(r.stdout.contains("hi"), "{}", r.stdout);
    }

    fn seed_groq(paths: &AppPaths) {
        let key = crate::config::SecretString::new("sk-secret".into());
        crate::auth::tests_policy::any_for_local_ids(paths);
        crate::credentials::save_credential(paths, "ollama", &key).unwrap();
    }

    fn seeded(input: &str) -> Run {
        connect_run_with(input, BTreeMap::new(), seed_groq)
    }

    fn no_leak(r: &Run) {
        for secret in ["sk-secret", "sk-new", "sk-ollama"] {
            assert!(!r.stdout.contains(secret) && !r.stderr.contains(secret));
        }
    }

    #[test]
    fn deleting_a_credential_purges_it_clears_the_active_model_and_stops_chat() {
        let mock = Mock::start(&TWO);
        let seed = |paths: &AppPaths| {
            seed_groq(paths);
            std::fs::write(&paths.config_file, "model = \"ollama/m1\"\n").unwrap();
        };
        let input = "/connect\nollama\n1\nsk-new\n/connect\nollama\n2\nhello\n/session\n/exit\n";
        let active = Some(ActiveModel {
            provider: "ollama".into(),
            model: "m1".into(),
            base_url: mock.base.clone(),
        });
        let r = session(input, ollama_at(&mock), seed, &|_| None, active);
        let before = chat_heads(&mock).len();
        assert!(r.stderr.contains("[1] Replace credential"), "{}", r.stderr);
        assert!(r.stderr.contains("[2] Delete credential"));
        assert!(r.stderr.contains("[3] Rotate vault key") && r.stderr.contains("[4] Cancel"));
        assert!(r.stdout.contains("disconnected ollama\n"), "{}", r.stdout);
        let creds = r.creds().unwrap_or_default();
        assert!(
            !creds.contains("ollama") && !creds.contains("sk-"),
            "{creds}"
        );
        assert!(r.stderr.contains("active model cleared"), "{}", r.stderr);
        assert!(r.stderr.contains("no model selected"), "{}", r.stderr);
        assert!(
            !r.config().unwrap().contains("model ="),
            "default model cleared"
        );
        assert_eq!(r.chat_calls, 0, "the old key was not sent");
        assert_eq!(before, 0);
        let cache = std::fs::read_to_string(r.home.join("catalog_cache.json")).unwrap();
        assert!(
            !cache.contains("\"m1\""),
            "cache entries for the credential are purged: {cache}"
        );
        no_leak(&r);
    }

    #[test]
    fn deleting_a_credential_leaves_the_active_model_of_another_provider_alone() {
        let seed = |paths: &AppPaths| seed_groq(paths);
        let input = "/connect\nollama\n2\n/exit\n";
        let other = Some(ActiveModel {
            provider: "lmstudio".into(),
            model: "m1".into(),
            base_url: "http://127.0.0.1:1/v1".into(),
        });
        let r = session(input, BTreeMap::new(), seed, &|_| None, other);
        assert!(!r.stderr.contains("active model cleared"), "{}", r.stderr);
    }

    #[test]
    fn connect_replace_verifies_and_saves_the_new_key_and_purges_the_old_cache() {
        let mock = Mock::start(&TWO);
        let r = session(
            "/connect\nollama\n1\nsk-new\n/exit\n",
            ollama_at(&mock),
            seed_groq,
            &|_| None,
            None,
        );
        assert!(mock.heads()[0]
            .to_lowercase()
            .contains("authorization: bearer sk-new"));
        let creds = r.creds().unwrap();
        assert!(
            creds.contains("sk-new") && !creds.contains("sk-secret"),
            "{creds}"
        );
        assert!(r.stdout.contains("connected ollama (1 models verified"));
        no_leak(&r);
    }

    #[test]
    fn connect_blank_at_the_replace_delete_prompt_cancels() {
        let r = seeded("/connect\nollama\n\n/session\n/exit\n");
        assert!(r.creds().unwrap().contains("sk-secret"));
        assert!(r.stdout.trim_end().ends_with("s1"));
        assert!(!r.stdout.contains("disconnected"));
    }

    #[test]
    fn rotating_the_vault_key_from_the_menu_keeps_the_credential_and_the_cache_id() {
        let r = seeded("/connect\nollama\n3\n/exit\n");
        assert!(r.stdout.contains("rotated the vault key"), "{}", r.stdout);
        assert!(r.creds().unwrap().contains("sk-secret"));
        assert!(r.stdout.contains("ollama credential fp-"), "{}", r.stdout);
    }

    #[test]
    fn connect_with_an_env_only_credential_does_not_offer_delete() {
        let mock = Mock::start(&TWO);
        let env = |name: &str| (name == "OLLAMA_API_KEY").then(|| "sk-env".to_owned());
        let r = session(
            "/connect\nollama\nsk-new\n/exit\n",
            ollama_at(&mock),
            |_| {},
            &env,
            None,
        );
        assert!(r.stderr.contains("environment variable"), "{}", r.stderr);
        assert!(!r.stderr.contains("Delete credential"));
        assert!(r.stdout.contains("connected ollama (1 models verified"));
        assert!(!r.stdout.contains("sk-env") && !r.stderr.contains("sk-env"));
    }

    #[test]
    fn disconnect_is_now_an_unknown_command_and_changes_nothing() {
        let r = seeded("/disconnect ollama\n/session\n/exit\n");
        assert!(
            r.stderr.contains("unknown command: /disconnect"),
            "{}",
            r.stderr
        );
        assert!(r.creds().unwrap().contains("ollama"));
        assert!(r.stdout.trim_end().ends_with("s1"));
    }

    const SSE: &str = "data: {\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\n\ndata: [DONE]\n\n";

    #[test]
    fn models_with_no_connected_providers_says_so_without_network() {
        let r = connect_run(
            "/models\n/model\n/refresh-models\n/session\n/exit\n",
            BTreeMap::new(),
        );
        let said = "no providers connected — run /connect first";
        assert_eq!(r.stderr.matches(said).count(), 3, "{}", r.stderr);
        assert_eq!(r.stdout, "s1\n");
        assert!(r.config().is_none());
    }

    fn seed_ollama_key(paths: &AppPaths) {
        let key = crate::config::SecretString::new("sk-ollama".into());
        crate::auth::tests_policy::any_for_local_ids(paths);
        crate::credentials::save_credential(paths, "ollama", &key).unwrap();
    }

    #[test]
    fn models_picker_lists_verified_models_with_tags_saves_and_the_next_turn_uses_them() {
        let mock = Mock::start(&TWO);
        let r = session(
            "/refresh-models\n/models\n2\nhello\n/exit\n",
            ollama_at(&mock),
            seed_ollama_key,
            &|_| None,
            None,
        );
        assert!(
            r.stdout.contains("ollama: 1 verified, 1 not verified"),
            "{}",
            r.stdout
        );
        assert!(
            r.stdout.contains("ollama\n  1. m1 [chat] [verified "),
            "{}",
            r.stdout
        );
        assert!(r.stdout.contains("  2. m2 [ready]"), "{}", r.stdout);
        assert!(r.config().unwrap().contains("model = \"ollama/m2\""));
        let chat = chat_heads(&mock);
        assert_eq!(chat.len(), 1, "{}", r.stderr);
        assert!(chat[0]
            .to_lowercase()
            .contains("authorization: bearer sk-ollama"));
        assert!(chat[0].contains("\"model\":\"m2\""), "{}", chat[0]);
        no_leak(&r);
    }

    #[test]
    fn models_lists_verified_with_latency_and_ready_ones_and_hides_failed_ones_from_the_picker() {
        use crate::catalog::{scan, ModelEntry, State, Target, Verdict};
        let mock = Mock::start(&TWO);
        let base = mock.base.clone();
        let seed = move |paths: &AppPaths| {
            seed_ollama_key(paths);
            let done = |id: &str, v: Verdict, ms: u64| {
                ModelEntry::discovered(id)
                    .begin_probe()
                    .finish(v, scan::now_unix(), ms, ms)
            };
            let ready = |id: &str| ModelEntry::discovered(id).advance(State::PendingVerification);
            let models = vec![
                done("fast-one", Verdict::Verified, 420),
                done("slow-one", Verdict::Slow, 12_100),
                ready("nvidia/nemotron-3-ultra-550b-a55b"),
                done("old-retired", Verdict::ModelRetired, 0),
                done("no-access", Verdict::ModelUnentitled, 0),
            ];
            let key = crate::config::SecretString::new("sk-ollama".into());
            let target = Target {
                provider: "ollama".into(),
                base_url: base.clone(),
                key: Some(key),
            };
            let home = &paths.athena_home;
            scan::store(home, scan::cache_key(&scan::fp_key(home), &target), models).unwrap();
        };
        let r = session(
            "/models

/models --failed
/exit
",
            ollama_at(&mock),
            seed,
            &|_| None,
            None,
        );
        let (picker, failed) = r.stdout.split_once("ollama/").expect("failed list");
        for want in [
            "fast-one [chat] [verified 420ms]",
            "slow-one [chat] [slow 12.1s]",
            "nvidia/nemotron-3-ultra-550b-a55b [ready]",
        ] {
            assert!(picker.contains(want), "{want}: {picker}");
        }
        assert!(
            !picker.contains("retired") && !picker.contains("no-access"),
            "{picker}"
        );
        assert!(failed.contains("old-retired ModelRetired"), "{failed}");
        assert!(
            failed.contains("ollama/no-access ModelUnentitled"),
            "{failed}"
        );
        assert!(mock.heads().is_empty(), "/models never touches the network");
    }

    #[test]
    fn models_without_a_cache_points_at_refresh() {
        let mock = Mock::start(&TWO);
        let r = session(
            "/models\n/exit\n",
            ollama_at(&mock),
            seed_ollama_key,
            &|_| None,
            None,
        );
        assert!(r.stderr.contains("run /refresh-models"), "{}", r.stderr);
        assert!(mock.heads().is_empty(), "/models never touches the network");
    }

    #[test]
    fn non_chat_models_are_not_listed_and_show_up_as_notchat_in_failed() {
        static MIXED: [(&str, Beh); 5] = [
            ("nv-embed-v1", Beh::Good),
            ("m2", Beh::Good),
            ("llama-guard-3", Beh::Good),
            ("content-safety-x", Beh::Good),
            ("m1", Beh::Good),
        ];
        let mock = Mock::start(&MIXED);
        let r = session(
            "/refresh-models\n/models\n\n/models --failed\n/exit\n",
            ollama_at(&mock),
            seed_ollama_key,
            &|_| None,
            None,
        );
        assert!(
            r.stdout.contains("1. m1") && r.stdout.contains("2. m2"),
            "{}",
            r.stdout
        );
        assert!(!r.stdout.contains("  3."), "{}", r.stdout);
        assert!(
            r.stdout.contains("ollama/nv-embed-v1 NotChat"),
            "{}",
            r.stdout
        );
        assert!(
            mock.heads().iter().all(|h| !h.contains("embed\"")),
            "non-chat models are never probed"
        );
    }

    #[test]
    fn refresh_reports_a_failing_provider_by_code_and_still_refreshes_the_healthy_one() {
        let mock = Mock::start(&TWO);
        let mut providers = ollama_at(&mock);
        let broken = ProviderEntry {
            base_url: "http://127.0.0.1:1/v1".into(),
            device_url: None,
            token_url: None,
        };
        providers.insert("lmstudio".into(), broken);
        let r = connect_run("/refresh-models\n/models\n\n/exit\n", providers);
        assert!(
            r.stderr
                .contains("lmstudio: refresh failed (network failure: could not connect"),
            "{}",
            r.stderr
        );
        assert!(r.stdout.contains("ollama: 1 verified"), "{}", r.stdout);
        assert!(r.stdout.contains("1. m1"));
        assert!(r.config().is_none(), "blank cancels");
    }

    #[test]
    fn a_generic_athena_api_key_is_sent_to_no_provider_on_refresh() {
        let (one, two) = (Mock::start(&TWO), Mock::start(&TWO));
        let mut providers = ollama_at(&one);
        let second = ProviderEntry {
            base_url: two.base.clone(),
            device_url: None,
            token_url: None,
        };
        providers.insert("lmstudio".into(), second);
        let env = |k: &str| (k == "ATHENA_API_KEY").then(|| "sk-test-PLANTED-0001".to_owned());
        let r = session(
            "/refresh-models
/exit
",
            providers,
            |_| {},
            &env,
            None,
        );
        let seen: Vec<String> = [one.heads(), two.heads()].concat();
        assert!(!seen.is_empty());
        assert!(seen.iter().all(|h| !h.contains("PLANTED")), "{seen:?}");
        assert!(
            r.stderr.contains("ATHENA_API_KEY is ignored"),
            "{}",
            r.stderr
        );
        assert!(!r.stderr.contains("PLANTED") && !r.stdout.contains("PLANTED"));
    }

    #[test]
    fn model_with_a_valid_value_switches_and_persists() {
        let (base, handle) = serve(vec![reply("200 OK", SSE)]);
        let input = "/model ollama/m9\nhello\n/exit\n";
        let r = session(input, override_groq(&base), |_| {}, &|_| None, None);
        let heads = handle.join().unwrap();
        assert!(r.config().unwrap().contains("model = \"ollama/m9\""));
        assert!(heads[0].contains("\"model\":\"m9\""), "{}", heads[0]);
    }

    #[test]
    fn model_with_an_invalid_value_keeps_the_old_state() {
        let (base, handle) = serve(vec![reply("200 OK", SSE)]);
        let old = ActiveModel {
            provider: "ollama".into(),
            model: "m1".into(),
            base_url: base.clone(),
        };
        let input = "/models nonsense\n/model a/b c\nhello\n/exit\n";
        let r = session(input, override_groq(&base), |_| {}, &|_| None, Some(old));
        let heads = handle.join().unwrap();
        assert_eq!(r.stderr.matches("invalid model").count(), 2, "{}", r.stderr);
        assert!(r.config().is_none());
        assert!(heads[0].contains("\"model\":\"m1\""), "{}", heads[0]);
    }

    #[test]
    fn a_chat_turn_with_no_active_model_reports_and_the_loop_continues() {
        let r = connect_run("hello\n/session\n/exit\n", BTreeMap::new());
        assert!(r.stderr.contains("no model selected — run /models first"));
        assert_eq!(r.chat_calls, 0);
        assert_eq!(r.stdout, "s1\n");
    }

    #[test]
    fn connect_with_blank_selection_does_nothing() {
        let r = connect_run("/connect\n\n/session\n/exit\n", BTreeMap::new());
        assert!(r.config().is_none() && r.creds().is_none());
        assert!(r.stdout.trim_end().ends_with("s1"));
    }

    #[test]
    fn connect_unknown_choice_and_empty_https_key_are_rejected() {
        let r = connect_run(
            "/connect\nnope\n/connect\nopenai\n\n/exit\n",
            BTreeMap::new(),
        );
        assert!(r.stderr.contains("unknown provider choice"));
        assert!(r.stderr.contains("API key is required"));
        assert!(r.creds().is_none());
    }

    #[test]
    fn a_web_page_with_status_200_is_diagnosed_as_a_web_page() {
        let (base, handle) = serve(vec![reply("200 OK", "<html>SECRETBODY</html>")]);
        let r = connect_run("/connect\nollama\nk\n/exit\n", override_groq(&base));
        handle.join().unwrap();
        let said = "endpoint returned a web page, not an API response; base_url should be the API root such as https://integrate.api.nvidia.com/v1";
        assert!(r.stderr.contains(said), "{}", r.stderr);
        assert!(!r.stderr.contains("SECRETBODY"));
    }

    #[test]
    fn a_key_with_spaces_is_rejected_before_any_request() {
        let closed = "http://127.0.0.1:1/v1";
        let r = connect_run(
            "/connect\nollama\nmy api key\n/exit\n",
            override_groq(closed),
        );
        assert!(
            r.stderr
                .contains("API key contains spaces; paste the key only"),
            "{}",
            r.stderr
        );
        assert!(!r.stderr.contains("could not verify"), "{}", r.stderr);
        assert!(!r.stderr.contains("my api key") && r.creds().is_none());
        let long = "k".repeat(513);
        let r = connect_run(
            &format!("/connect\nollama\n{long}\n/exit\n"),
            override_groq(closed),
        );
        assert!(r.stderr.contains("longer than 512"), "{}", r.stderr);
        assert!(!r.stderr.contains(&long));
    }
}

#[test]
fn connect_device_path_stores_an_oauth_session_after_device_code_and_token_calls() {
    use connect_tests::*;
    let device = r#"{"device_code":"dc","user_code":"AB-12","verification_uri":"https://example.test/a","interval":1}"#;
    let (base, handle) = serve(vec![
        reply("200 OK", device),
        reply(
            "200 OK",
            r#"{"access_token":"tok-dev","refresh_token":"rt-dev","expires_in":3600}"#,
        ),
        reply("200 OK", r#"{"data":[{"id":"m1"}]}"#),
    ]);
    let mut providers = override_groq(&base);
    let entry = providers.get_mut("ollama").unwrap();
    entry.device_url = Some(format!("{base}/device"));
    entry.token_url = Some(format!("{base}/token"));
    let r = connect_run("/connect\nollama\n2\n/exit\n", providers);
    let heads = handle.join().unwrap();
    assert!(heads[2]
        .to_lowercase()
        .contains("authorization: bearer tok-dev"));
    assert!(
        r.stdout.contains("connected ollama (0 models"),
        "{}",
        r.stdout
    );
    let session = r.oauth("ollama").expect("an oauth session was stored");
    assert_eq!(
        session.access_token.as_deref().map(String::as_str),
        Some("tok-dev")
    );
    assert_eq!(
        session.refresh_token.as_deref().map(String::as_str),
        Some("rt-dev")
    );
    assert!(session.record.metadata.expires_at.is_some() && !session.record.metadata.revoked);
    // The token is not also an API key: the plain key map has nothing for the provider.
    let keys = r.creds().unwrap_or_default();
    assert!(
        !keys.contains("tok-dev") && !keys.contains("ollama"),
        "{keys}"
    );
    assert!(!r.stdout.contains("tok-dev") && !r.stderr.contains("tok-dev"));
    assert!(!r.stdout.contains("rt-dev") && !r.stderr.contains("rt-dev"));
}

#[test]
fn a_refused_connect_device_login_stores_nothing() {
    use connect_tests::*;
    let device = r#"{"device_code":"dc","user_code":"AB-12","verification_uri":"https://example.test/a","interval":1}"#;
    let (base, handle) = serve(vec![
        reply("200 OK", device),
        reply("400 Bad Request", r#"{"error":"access_denied"}"#),
    ]);
    let mut providers = override_groq(&base);
    let entry = providers.get_mut("ollama").unwrap();
    entry.device_url = Some(format!("{base}/device"));
    entry.token_url = Some(format!("{base}/token"));
    let r = connect_run("/connect\nollama\n2\n/exit\n", providers);
    handle.join().unwrap();
    assert!(r.stderr.contains("device login failed"), "{}", r.stderr);
    assert!(r.oauth("ollama").is_none());
    assert!(r.creds().is_none());
}

mod first_run_tests {
    use super::*;
    use crate::config::{AppPaths, ProviderEntry, SecretString};
    use std::collections::BTreeMap;

    const CONNECT_PROMPT: &str = "provider (number or name";

    struct First {
        stdout: String,
        stderr: String,
        home: PathBuf,
        _fx: Fixture,
    }

    impl First {
        fn read(&self, name: &str) -> Option<String> {
            if name == "credentials.vault" {
                return crate::cmd::interactive::tests::stored_credentials(&self.home);
            }
            std::fs::read_to_string(self.home.join(name)).ok()
        }
    }

    /// Announces startup and enters the loop over one scripted input, as `run()` does.
    fn first_run(
        input: &str,
        providers: BTreeMap<String, ProviderEntry>,
        seed: impl FnOnce(&AppPaths),
        active: Option<ActiveModel>,
    ) -> First {
        let fx = Fixture::new("first");
        let home = fx.dir.join("home");
        let paths = AppPaths {
            athena_home: home.clone(),
            config_file: home.join("config.toml"),
            sessions_dir: fx.dir.clone(),
        };
        std::fs::create_dir_all(&home).unwrap();
        seed(&paths);
        let http = provider::Agents::new(5);
        let cancel = CancelFlag::new();
        let c = Connect {
            providers,
            paths: &paths,
            http: &http,
            env: &|_| None,
            session_keys: BTreeMap::new(),
            subscription: None,
        };
        let mut cursor = Cursor::new(input.as_bytes().to_vec());
        let (mut out, mut err) = (Vec::new(), Vec::new());
        announce_start(true, "s1", active.is_some(), &mut err).unwrap();
        let broker = CredentialBroker::new();
        let settings = Settings {
            broker: &broker,
            root: &fx.dir,
            mode: WorkMode::Auto,
            max_turns: 4,
            dir: &fx.dir,
            id: "s1",
            prior: Vec::new(),
            cancel: &cancel,
            model: active,
            connect: Some(c),
        };
        run_loop(
            &mut cursor,
            &mut out,
            &mut err,
            settings,
            |t, messages, on_delta| {
                let (url, model) = (&t.active.base_url, &t.active.model);
                provider::stream_chat_with(
                    &http.route(&t.active.provider, url).unwrap(),
                    t.key,
                    model,
                    messages,
                    None,
                    on_delta,
                )
            },
            |_, _| Ok(String::new()),
        )
        .unwrap();
        First {
            stdout: String::from_utf8(out).unwrap(),
            stderr: String::from_utf8(err).unwrap(),
            home,
            _fx: fx,
        }
    }

    fn seed_key(p: &AppPaths) {
        let key = SecretString::new("sk-secret".into());
        crate::credentials::save_credential(p, "ollama", &key).unwrap();
    }

    const HINT: &str = "no model selected — run /connect and /models to get started";

    #[test]
    fn unconfigured_start_enters_the_loop_with_one_hint_and_no_wizard() {
        let r = first_run("/exit\n", BTreeMap::new(), |_| {}, None);
        assert!(r.stdout.is_empty(), "{}", r.stdout);
        assert!(!r.stderr.contains(CONNECT_PROMPT), "{}", r.stderr);
        assert_eq!(r.stderr.matches(HINT).count(), 1, "{}", r.stderr);
        assert!(r.stderr.starts_with("session: s1\n"), "{}", r.stderr);
        assert!(r.read("config.toml").is_none() && r.read("credentials.vault").is_none());
    }

    #[test]
    fn unconfigured_start_accepts_connect_models_and_chat_in_the_loop() {
        use crate::cmd::interactive::mock::{Beh, Mock};
        static MODELS: [(&str, Beh); 2] = [("m1", Beh::Good), ("m2", Beh::Good)];
        let mock = Mock::start(&MODELS);
        let base = &mock.base;
        let input =
            format!("/connect\ncustom\nlmstudio\n{base}\n\n\nsk-one\n/models\n2\nhello\n/exit\n");
        let seed = crate::auth::tests_policy::any_for_local_ids;
        let r = first_run(&input, BTreeMap::new(), seed, None);
        let heads = mock.heads();
        assert_eq!(r.stderr.matches(HINT).count(), 1, "{}", r.stderr);
        assert!(r.read("credentials.vault").unwrap().contains("sk-one"));
        assert!(r
            .read("config.toml")
            .unwrap()
            .contains("model = \"lmstudio/m2\""));
        let chat = heads
            .iter()
            .find(|h| h.contains("\"stream\":true"))
            .unwrap();
        assert!(chat.starts_with("POST /v1/chat/completions"), "{chat}");
        assert!(chat.contains("\"model\":\"m2\""), "{chat}");
        assert!(r.stdout.contains("hi"), "{}", r.stdout);
        assert!(!r.stdout.contains("sk-one") && !r.stderr.contains("sk-one"));
    }

    #[test]
    fn configured_start_enters_the_loop_with_no_hint() {
        let r = first_run(
            "/session\n/exit\n",
            BTreeMap::new(),
            seed_key,
            Some(test_model()),
        );
        assert_eq!(r.stdout, "s1\n");
        assert_eq!(r.stderr, "session: s1\n");
    }

    #[test]
    fn resumed_unconfigured_start_prints_only_the_hint() {
        let mut err = Vec::new();
        announce_start(false, "s1", false, &mut err).unwrap();
        assert_eq!(String::from_utf8(err).unwrap(), format!("{HINT}\n"));
    }

    fn startup_env(dir: &std::path::Path) -> impl Fn(&str) -> Option<String> {
        let home = dir.to_string_lossy().into_owned();
        move |k: &str| (k == "ATHENA_HOME").then(|| home.clone())
    }

    #[test]
    fn corrupt_config_is_a_config_error_that_does_not_echo_the_file() {
        use clap::Parser;
        let fx = Fixture::new("first-corrupt");
        std::fs::write(fx.dir.join("config.toml"), "model = TOPSECRET-CONTENT [[[").unwrap();
        let cli = Cli::try_parse_from(["athena"]).unwrap();
        let env = startup_env(&fx.dir);
        let err = load_startup(&cli, &env, &fx.dir).map(|_| ()).unwrap_err();
        // AppError::Config maps to exit code 2.
        assert!(matches!(err, AppError::Config(_)), "{err}");
        assert!(!err.to_string().contains("TOPSECRET"), "{err}");
    }

    #[test]
    fn missing_model_and_key_do_not_fail_startup_loading() {
        use clap::Parser;
        let fx = Fixture::new("first-empty");
        let cli = Cli::try_parse_from(["athena"]).unwrap();
        let env = startup_env(&fx.dir);
        let (config, _) = load_startup(&cli, &env, &fx.dir).unwrap();
        assert!(config.model.is_none());
    }
}

/// Whole-life round trips: every boot rebuilds its state from disk exactly as `run()` does.
mod lifecycle_tests {
    use super::*;
    use crate::cmd::interactive::mock::{Beh, Mock};
    use crate::config::{AppPaths, Config};

    const HINT: &str = "no model selected";
    const CONNECT_PROMPT: &str = "provider (number or name";
    static MODELS: [(&str, Beh); 2] = [("m1", Beh::Good), ("m2", Beh::Good)];

    struct Boot {
        stdout: String,
        stderr: String,
    }

    /// One fresh process: config and key come from `home` only (ATHENA_HOME), as in `run()`.
    fn boot(fx: &Fixture, input: &str) -> Boot {
        let home = fx.dir.join("home");
        let home_str = home.to_string_lossy().into_owned();
        let env = move |k: &str| (k == "ATHENA_HOME").then(|| home_str.clone());
        let cli = <Cli as clap::Parser>::try_parse_from(["athena"]).unwrap();
        let (config, paths): (Config, AppPaths) = load_startup(&cli, &env, &fx.dir).unwrap();
        let active = initial_model(config.model, &config.providers).unwrap();
        let http = provider::Agents::new(5);
        let (mut out, mut err) = (Vec::new(), Vec::new());
        announce_start(true, "s1", active.is_some(), &mut err).unwrap();
        let broker = CredentialBroker::new();
        let settings = Settings {
            broker: &broker,
            root: &fx.dir,
            mode: WorkMode::Auto,
            max_turns: 4,
            dir: &fx.dir,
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
        let broker = CredentialBroker::new();
        let (cancel, schemas) = (CancelFlag::new(), tools::schemas());
        run_loop(
            &mut Cursor::new(input.as_bytes().to_vec()),
            &mut out,
            &mut err,
            settings,
            |t, messages, on_delta| {
                let seams = (&cancel, &schemas);
                broker_chat(&broker, &http, seams, t, messages, on_delta)
            },
            |_, _| Ok(String::new()),
        )
        .unwrap();
        Boot {
            stdout: String::from_utf8(out).unwrap(),
            stderr: String::from_utf8(err).unwrap(),
        }
    }

    fn read(fx: &Fixture, name: &str) -> String {
        if name == "credentials.vault" {
            let home = fx.dir.join("home");
            return crate::cmd::interactive::tests::stored_credentials(&home).unwrap_or_default();
        }
        std::fs::read_to_string(fx.dir.join("home").join(name)).unwrap_or_default()
    }

    /// The chat turns (streamed requests) the server saw; probes are non-streamed.
    fn chats(mock: &Mock) -> Vec<String> {
        let all = mock.heads();
        all.into_iter()
            .filter(|h| h.starts_with("POST /v1/chat/completions") && h.contains("\"stream\":true"))
            .collect()
    }

    fn assert_chat(head: &str, model: &str, key: &str) {
        let lower = head.to_ascii_lowercase();
        assert!(
            lower.contains(&format!("authorization: bearer {key}")),
            "{head}"
        );
        assert!(head.contains(&format!("\"model\":\"{model}\"")), "{head}");
    }

    fn assert_clean_boot(b: &Boot, secrets: &[&str]) {
        assert!(
            !b.stderr.contains(HINT) && !b.stderr.contains(CONNECT_PROMPT),
            "{}",
            b.stderr
        );
        assert!(b.stdout.contains("hi"), "{}", b.stdout);
        for s in secrets {
            assert!(!b.stdout.contains(s) && !b.stderr.contains(s));
        }
    }

    #[test]
    fn connect_models_chat_then_restart_then_switch_key_and_model_then_restart() {
        let fx = Fixture::new("lifecycle");
        let mock = Mock::start(&MODELS);
        let base = &mock.base;
        std::fs::create_dir_all(fx.dir.join("home")).unwrap();
        crate::auth::tests_policy::any_for_local_ids(&AppPaths {
            athena_home: fx.dir.join("home"),
            config_file: fx.dir.join("home").join("config.toml"),
            sessions_dir: fx.dir.clone(),
        });

        // Boot 1: nothing exists. /connect (verified live), /models (saved), chat.
        let input =
            format!("/connect\ncustom\nlmstudio\n{base}\n\n\nsk-one\n/models\n2\nhello\n/exit\n");
        let b1 = boot(&fx, &input);
        assert!(b1.stderr.contains(HINT), "{}", b1.stderr);
        assert!(read(&fx, "credentials.vault").contains("sk-one"));
        assert!(read(&fx, "config.toml").contains("model = \"lmstudio/m2\""));

        // Boot 2: restart. Model and key come from disk, through a fresh broker.
        let b2 = boot(&fx, "again\n/exit\n");
        assert_clean_boot(&b2, &["sk-one"]);

        // Boot 3: replace the key and switch the model; the very next turn uses both.
        let b3 = boot(
            &fx,
            "/connect\nlmstudio\n1\nsk-two\n/model lmstudio/m1\nhello\n/exit\n",
        );
        assert!(b3.stdout.contains("connected lmstudio"), "{}", b3.stdout);
        let (creds, config) = (read(&fx, "credentials.vault"), read(&fx, "config.toml"));
        assert!(
            creds.contains("sk-two") && !creds.contains("sk-one"),
            "{creds}"
        );
        assert!(
            config.contains("model = \"lmstudio/m1\"") && config.contains("[providers.lmstudio]")
        );

        // Boot 4: restart again; the switched values persisted.
        let b4 = boot(&fx, "once more\n/exit\n");
        assert_clean_boot(&b4, &["sk-one", "sk-two"]);

        let seen = chats(&mock);
        assert_eq!(seen.len(), 4, "{seen:?}");
        assert_chat(&seen[0], "m2", "sk-one");
        assert_chat(&seen[1], "m2", "sk-one");
        assert_chat(&seen[2], "m1", "sk-two");
        assert_chat(&seen[3], "m1", "sk-two");
    }
}

#[test]
fn session_broker_keeps_limits_across_turns() {
    let key = SecretString::new("sk-test-0001-abcdef".into());
    let route = crate::auth::policy::Route::Credential(crate::auth::AuthType::ApiKey);
    let broker = CredentialBroker::with_limits(1, 16);
    // Turn 1: minted and still in flight.
    let held = broker
        .mint(route, Some(&key), "acme", None, "chat")
        .unwrap();
    // Turn 2 (same session): the limit still counts turn 1's lease.
    let refused = broker
        .mint(route, Some(&key), "acme", None, "chat")
        .err()
        .unwrap();
    assert!(refused.to_string().contains("too many"), "{refused}");
    drop(held);
    assert!(broker.mint(route, Some(&key), "acme", None, "chat").is_ok());
    // The key was removed: no lease is minted for a key route without one.
    assert!(broker.mint(route, None, "acme", None, "chat").is_err());
    // A new session starts clean.
    let fresh = CredentialBroker::with_limits(1, 16);
    assert!(fresh.mint(route, Some(&key), "acme", None, "chat").is_ok());
}

#[test]
fn a_persisted_revocation_keeps_the_key_away_from_the_broker_path() {
    use crate::auth::{AccountId, AuthProviderId};
    let fx = Fixture::new("revoked-turn");
    let paths = crate::config::AppPaths {
        athena_home: fx.dir.join("home"),
        config_file: fx.dir.join("home").join("config.toml"),
        sessions_dir: fx.dir.clone(),
    };
    let key = SecretString::new("sk-test-REVOKE-0001".into());
    crate::auth::tests_policy::any_for_local_ids(&paths);
    crate::credentials::save_credential(&paths, "ollama", &key).unwrap();
    let http = provider::Agents::new(5);
    let c = Connect {
        providers: BTreeMap::new(),
        paths: &paths,
        http: &http,
        env: &|_| None,
        session_keys: BTreeMap::new(),
        subscription: None,
    };
    let active = ActiveModel {
        provider: "ollama".into(),
        model: "m".into(),
        base_url: "http://127.0.0.1:9/v1".into(),
    };
    let mut err = Vec::new();
    let broker = CredentialBroker::new();
    let usable = turn_target(&broker, Some(&c), Some(&active), &mut err).unwrap();
    assert!(
        usable.is_some_and(|(_, r)| r.key.is_some()),
        "sanity: usable before revoking"
    );

    let (id, account) = (AuthProviderId::new("ollama").unwrap(), AccountId::default());
    let fp = crate::scanner::FingerprintKey::unkeyed();
    crate::credentials::revoke_credential(&paths, &fp, &id, &account).unwrap();
    let revoked = turn_target(&broker, Some(&c), Some(&active), &mut err).unwrap();
    assert!(revoked.is_none(), "a revoked key must not reach the broker");
    let shown = String::from_utf8(err).unwrap();
    assert!(
        shown.contains("revoked") && !shown.contains("REVOKE-0001"),
        "{shown}"
    );
}

/// `one` runs a tool step and then the provider fails; `two` is answered normally.
fn fail_after_a_step(
    dir: &std::path::Path,
    sessions_dir: &std::path::Path,
    error: AppError,
) -> (Out, Vec<Value>) {
    let rig = Rig::new(dir);
    let broker = CredentialBroker::new();
    let settings = Settings {
        broker: &broker,
        root: dir,
        mode: WorkMode::Auto,
        max_turns: 4,
        dir: sessions_dir,
        id: "s1",
        prior: Vec::new(),
        cancel: &CancelFlag::new(),
        connect: Some(rig.connect()),
        model: Some(test_model()),
    };
    let mut turns = tool_then_text("read_file", "{}");
    turns[1] = Err(error);
    turns.push(say("after"));
    let script = RefCell::new(VecDeque::from(turns));
    let sent = RefCell::new(Vec::new());
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let result = run_loop(
        &mut Cursor::new(b"one\ntwo\n".to_vec()),
        &mut out,
        &mut err,
        settings,
        |_, messages, _| {
            *sent.borrow_mut() = messages.as_array().unwrap().clone();
            script.borrow_mut().pop_front().expect("scripted turn")
        },
        |_, _| Ok("ok".into()),
    );
    let out = Out {
        result,
        stdout: String::from_utf8(out).unwrap(),
        stderr: String::from_utf8(err).unwrap(),
        chat_calls: 0,
        modes: Vec::new(),
        saved: sessions::load_session(sessions_dir, "s1").unwrap_or_default(),
    };
    (out, sent.into_inner())
}

#[test]
fn a_failed_turn_keeps_its_completed_steps_and_the_next_line_sends_them() {
    let fx = Fixture::new("keep-steps");
    let (o, sent) = fail_after_a_step(&fx.dir, &fx.dir, AppError::Runtime("boom".into()));
    assert!(o.result.is_ok(), "the session stays open");
    assert!(o.stderr.contains("athena: boom"), "{}", o.stderr);
    let roles: Vec<_> = sent.iter().map(|m| m["role"].as_str().unwrap()).collect();
    assert_eq!(roles, ["system", "user", "assistant", "tool", "user"]);
    assert_eq!(o.saved.len(), 5);
    assert_eq!(o.saved[2]["content"], "ok");
}

#[test]
fn a_failed_progress_save_reports_both_errors() {
    let fx = Fixture::new("save-fails");
    let blocked = fx.dir.join("not-a-dir");
    std::fs::write(&blocked, "x").unwrap();
    let (o, _) = fail_after_a_step(&fx.dir, &blocked, AppError::Runtime("boom".into()));
    assert!(o.stderr.contains("athena: boom"), "{}", o.stderr);
    assert!(o.stderr.contains("progress not saved"), "{}", o.stderr);
    assert!(!o.stderr.contains("steps were saved"), "{}", o.stderr);
    // The next turn succeeds, but its save fails too: said, and the session stays open.
    assert_eq!(o.stderr.matches("not saved").count(), 2, "{}", o.stderr);
    // The last try, at exit, still fails: the work is lost, so the exit status says so.
    assert!(o.result.is_err());
}

#[test]
fn a_saved_failed_turn_says_what_was_kept() {
    let fx = Fixture::new("says-saved");
    let (o, _) = fail_after_a_step(&fx.dir, &fx.dir, AppError::Runtime("boom".into()));
    assert!(
        o.stderr.contains(
            "athena: the turn failed; completed steps were saved, \
             except any step containing a blocked secret\n"
        ),
        "{}",
        o.stderr
    );
}

#[test]
fn a_rejected_request_says_nothing_was_saved_and_file_changes_remain() {
    let fx = Fixture::new("rejected");
    let error = provider::ProviderError::new(provider::ErrorKind::ProviderInternal, "HTTP 413")
        .with_status(413, false);
    let (o, sent) = fail_after_a_step(&fx.dir, &fx.dir, error.into());
    // The system message and the new line.
    assert_eq!(
        sent.len(),
        2,
        "the next line starts from the untouched transcript"
    );
    assert!(!o.stderr.contains("steps were saved"), "{}", o.stderr);
    assert!(
        o.stderr.contains("changes already made to files remain"),
        "{}",
        o.stderr
    );
}

#[test]
fn old_tool_output_is_trimmed_from_what_is_sent_and_said_once() {
    let fx = Fixture::new("trim");
    let broker = CredentialBroker::new();
    let big = "word ".repeat(30_000);
    let mut prior = vec![serde_json::json!({"role": "user", "content": "start"})];
    for id in ["a", "b", "c"] {
        prior.push(
            serde_json::json!({"role": "assistant", "content": null, "tool_calls": [
            {"id": id, "type": "function", "function": {"name": "grep", "arguments": "{}"}}]}),
        );
        prior.push(serde_json::json!({"role": "tool", "tool_call_id": id, "content": big}));
    }
    let settings = Settings {
        broker: &broker,
        root: &fx.dir,
        mode: WorkMode::Manual,
        max_turns: 4,
        dir: &fx.dir,
        id: "s1",
        prior,
        cancel: &CancelFlag::new(),
        connect: Some(fx.rig.connect()),
        model: Some(test_model()),
    };
    let sent = RefCell::new(Vec::new());
    let (mut out, mut err) = (Vec::new(), Vec::new());
    run_loop(
        &mut Cursor::new(b"one\ntwo\n".to_vec()),
        &mut out,
        &mut err,
        settings,
        |_, messages, _| {
            sent.borrow_mut().push(messages.clone());
            Ok(text_turn("ok"))
        },
        |_, _| Ok("ok".into()),
    )
    .unwrap();
    let sent = sent.into_inner();
    assert_eq!(sent.len(), 2);
    for request in &sent {
        assert!(request[3]["content"]
            .as_str()
            .unwrap()
            .contains("removed to save space"));
        assert_eq!(request[3]["tool_call_id"], "a");
        assert_eq!(request[7]["content"], big.as_str());
    }
    let saved = fx.saved();
    assert_eq!(
        saved
            .iter()
            .filter(|m| m["content"] == big.as_str())
            .count(),
        3
    );
    let err = String::from_utf8(err).unwrap();
    assert_eq!(
        err.matches("old tool output is now shortened").count(),
        1,
        "{err}"
    );
}

#[test]
fn a_broken_stderr_at_the_trim_notice_does_not_lose_the_turn() {
    struct Broken;
    impl std::io::Write for Broken {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::ErrorKind::BrokenPipe.into())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let fx = Fixture::new("trim-broken");
    let broker = CredentialBroker::new();
    let big = "word ".repeat(60_000);
    let prior =
        vec![serde_json::json!({"role": "tool", "tool_call_id": "a", "content": big.as_str()})];
    let settings = Settings {
        broker: &broker,
        root: &fx.dir,
        mode: WorkMode::Manual,
        max_turns: 4,
        dir: &fx.dir,
        id: "s1",
        prior,
        cancel: &CancelFlag::new(),
        connect: Some(fx.rig.connect()),
        model: Some(test_model()),
    };
    let result = run_loop(
        &mut Cursor::new(b"one\n".to_vec()),
        &mut Vec::new(),
        &mut Broken,
        settings,
        |_, _, _| Ok(text_turn("ok")),
        |_, _| Ok("ok".into()),
    );
    assert!(result.is_ok(), "{result:?}");
    assert_eq!(fx.saved().len(), 3);
}

#[test]
fn ctrl_c_surfacing_as_another_error_adds_no_failed_turn_warning() {
    let fx = Fixture::new("cancel-warning");
    let broker = CredentialBroker::new();
    let cancel = CancelFlag::new();
    let settings = Settings {
        broker: &broker,
        root: &fx.dir,
        mode: WorkMode::Auto,
        max_turns: 4,
        dir: &fx.dir,
        id: "s1",
        prior: Vec::new(),
        cancel: &cancel,
        connect: Some(fx.rig.connect()),
        model: Some(test_model()),
    };
    let mut turns = VecDeque::from(tool_then_text("read_file", "{}"));
    turns[1] = Err(AppError::Runtime("boom".into()));
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let result = run_loop(
        &mut Cursor::new(b"one\n".to_vec()),
        &mut out,
        &mut err,
        settings,
        |_, _, _| {
            let turn = turns.pop_front().expect("scripted turn");
            if turn.is_err() {
                cancel.cancel();
            }
            turn
        },
        |_, _| Ok("ok".into()),
    );
    assert!(matches!(result, Err(AppError::Cancelled)), "{result:?}");
    let err = String::from_utf8(err).unwrap();
    assert!(!err.contains("nothing from it was saved"), "{err}");
}

#[test]
fn discarding_drops_lines_the_reader_thread_already_buffered() {
    use crate::tools::typeahead::AnswerInput;
    use std::io::BufRead;

    let (want_tx, want_rx) = std::sync::mpsc::channel();
    let (lines_tx, lines_rx) = std::sync::mpsc::channel();
    // One read delivers a chat line and a typed-ahead `y`; the answer arrives later.
    let input = std::io::Read::chain(&b"chat\ny\n"[..], &b"n\n"[..]);
    std::thread::spawn(move || {
        super::reader::pump_lines(std::io::BufReader::new(input), want_rx, lines_tx)
    });
    let cancel = CancelFlag::new();
    let mut reader = super::reader::ChannelReader::new(want_tx, lines_rx, &cancel);
    reader.flush = || Ok(false);
    let line = |reader: &mut super::reader::ChannelReader| {
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        line
    };
    assert_eq!(line(&mut reader), "chat\n");
    assert!(reader.discard_pending().unwrap(), "the `y` was dropped");
    assert!(!reader.discard_pending().unwrap(), "nothing left");
    assert_eq!(line(&mut reader), "n\n");
    reader.flush = || Ok(true);
    assert!(reader.discard_pending().unwrap(), "the terminal had input");
    reader.flush = || Err(std::io::Error::other("no console"));
    assert!(reader.discard_pending().is_err());
}
