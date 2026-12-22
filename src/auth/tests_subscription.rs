//! Subscription adapter tests. Every CLI here is a mock written into an isolated temp directory:
//! a `.cmd` file on Windows, a `/bin/sh` script on Unix (the Unix branch of `script` is
//! compiled only there). No vendor CLI, network or live account is involved.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use super::subscription::{
    adapter_for, authorized_turn, inspect_status, resolve_binary, AuthCapabilities, CliAdapter,
    SubscriptionEntitlement, TurnRequest, ADAPTERS,
};
use super::*;
use crate::cancel::CancelFlag;
use crate::error::AppError;

pub(crate) const PLANT: &str = "sk-test-PLANTED-SUBSCRIPTION-0001";
const NOW: u64 = 1_000;
const SHORT: Duration = Duration::from_millis(400);
const LONG: Duration = Duration::from_secs(90);
static COUNTER: AtomicU32 = AtomicU32::new(0);

pub(crate) static MOCK: CliAdapter = CliAdapter {
    provider: "mockprov",
    binary: "mockcli",
    status_args: &["status"],
    turn_args: &["turn"],
    model_flag: Some("--model"),
    signin: Some("mockcli login"),
    models: &["mock-*", "exact-model"],
    known: &["mock-a", "mock-large"],
};

/// A temp directory removed on drop.
pub(crate) struct Tmp(pub PathBuf);

impl Tmp {
    pub(crate) fn new(label: &str) -> Self {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let dir =
            std::env::temp_dir().join(format!("athena-sub-{label}-{}-{n}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        Self(dir.canonicalize().unwrap())
    }

    pub(crate) fn read(&self, name: &str) -> Option<String> {
        fs::read_to_string(self.0.join(name)).ok()
    }
}

impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// What a mock CLI does when run.
pub(crate) enum Behavior {
    /// Records its call, environment and stdin, prints `text` and exits with `code`.
    Reply(&'static str, u8),
    /// Records its call, sleeps about six seconds, then writes `finished.txt`.
    Sleep,
    /// Records its call, then prints far more than the output cap and never stops.
    Flood,
    /// Records its call, prints far more than the output cap, then exits 0.
    FloodThenExit,
}

/// One output line of the flood mocks: plain text, short enough for a `cmd` variable.
const FLOOD_LINE_LEN: usize = 4000;

#[cfg(windows)]
fn script(behavior: &Behavior) -> (String, &'static str) {
    let record = "echo %* >> \"%~dp0calls.txt\"\r\n";
    let body = match behavior {
        Behavior::Reply(text, code) => format!(
            "{record}set > \"%~dp0env.txt\"\r\nfindstr \"^\" > \"%~dp0prompt.txt\"\r\necho {text}\r\nexit /b {code}\r\n"
        ),
        Behavior::Sleep => {
            format!("{record}ping -n 7 127.0.0.1 >nul\r\necho done > \"%~dp0finished.txt\"\r\n")
        }
        Behavior::Flood => format!(
            "{record}set \"line={}\"\r\n:l\r\necho %line%\r\ngoto l\r\n",
            "a".repeat(FLOOD_LINE_LEN)
        ),
        Behavior::FloodThenExit => format!(
            "{record}set \"line={}\"\r\nfor /L %%i in (1,1,400) do echo %line%\r\n",
            "a".repeat(FLOOD_LINE_LEN)
        ),
    };
    (format!("@echo off\r\n{body}"), ".cmd")
}

#[cfg(unix)]
fn script(behavior: &Behavior) -> (String, &'static str) {
    let record = "d=$(dirname \"$0\")\necho \"$@\" >> \"$d/calls.txt\"\n";
    let body = match behavior {
        Behavior::Reply(text, code) => format!(
            "{record}env > \"$d/env.txt\"\ncat > \"$d/prompt.txt\"\necho {text}\nexit {code}\n"
        ),
        Behavior::Sleep => format!("{record}sleep 6\necho done > \"$d/finished.txt\"\n"),
        Behavior::Flood => format!("{record}exec yes {}\n", "a".repeat(FLOOD_LINE_LEN)),
        Behavior::FloodThenExit => {
            format!("{record}yes {} | head -n 400\n", "a".repeat(FLOOD_LINE_LEN))
        }
    };
    (format!("#!/bin/sh\n{body}"), "")
}

/// Writes the mock as `mockcli` into `dir` and returns its path.
pub(crate) fn write_mock(dir: &Path, behavior: &Behavior) -> PathBuf {
    let (text, ext) = script(behavior);
    let path = dir.join(format!("mockcli{ext}"));
    fs::write(&path, text).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    }
    path
}

pub(crate) fn entitlement() -> SubscriptionEntitlement {
    SubscriptionEntitlement {
        handle: "me".into(),
        plan: "pro".into(),
        models: vec!["mock-*".into(), "exact-model".into()],
        usage_note: "managed by the vendor CLI".into(),
        expires_at: None,
        status: AuthStatus::Unverified,
    }
}

fn request<'a>(
    ent: &'a SubscriptionEntitlement,
    binary: &'a Path,
    model: &'a str,
) -> TurnRequest<'a> {
    TurnRequest {
        entitlement: ent,
        adapter: &MOCK,
        binary,
        model,
        prompt: "hello from athena",
        now: NOW,
        timeout: LONG,
    }
}

fn pid(s: &str) -> AuthProviderId {
    AuthProviderId::new(s).unwrap()
}

#[test]
fn capabilities_refuse_raw_secrets_and_state_delegation_only() {
    let caps = AuthCapabilities::CLI_SUBSCRIPTION;
    assert!(!caps.supports_raw_api_key && !caps.supports_token_refresh);
    assert!(caps.supports_cli_delegation);
    assert_eq!(
        caps.extract_secret().err(),
        Some(AuthError::UnsupportedOperation)
    );
    assert_eq!(AuthType::CliSubscription.as_str(), "cli_subscription");
}

#[test]
fn registry_names_the_three_official_clis_with_fixed_arguments() {
    let names: Vec<_> = ADAPTERS.iter().map(|a| a.binary).collect();
    assert_eq!(names, ["claude", "codex", "gemini"]);
    for adapter in &ADAPTERS {
        assert!(!adapter.status_args.is_empty() && !adapter.turn_args.is_empty());
        assert!(adapter.models.iter().all(|m| !m.is_empty()));
    }
    assert_eq!(
        adapter_for(&ADAPTERS, &pid("anthropic")).unwrap().binary,
        "claude"
    );
    assert_eq!(
        adapter_for(&ADAPTERS, &pid("nowhere")).err(),
        Some(AuthError::UnsupportedOperation)
    );
}

#[test]
fn entitlement_allows_listed_models_and_prefixes_only() {
    let ent = entitlement();
    assert_eq!(ent.authorize("mock-large", NOW), Ok(()));
    assert_eq!(ent.authorize("exact-model", NOW), Ok(()));
    for bad in [
        "exact-model-2",
        "other",
        "",
        "-mock-x",
        "mock- x",
        "mock-\n",
    ] {
        assert_eq!(
            ent.authorize(bad, NOW),
            Err(AuthError::UnsupportedEntitlement),
            "{bad:?}"
        );
    }
}

#[test]
fn listings_show_concrete_names_only_and_never_a_pattern() {
    // Arrange: MOCK covers `mock-*` (known: mock-a, mock-large) and the exact `exact-model`.
    let ent = entitlement();
    let id = AuthProviderId::new("mockprov").unwrap();
    // Act
    let listed = super::subscription::listed_models(std::slice::from_ref(&MOCK), &id, &ent);
    // Assert
    assert_eq!(listed, ["mock-a", "mock-large", "exact-model"]);
    assert!(listed.iter().all(|m| !m.contains('*')), "{listed:?}");
    let none = AuthProviderId::new("unknownprov").unwrap();
    assert!(
        super::subscription::listed_models(std::slice::from_ref(&MOCK), &none, &ent).is_empty()
    );
}

#[test]
fn entitlement_refuses_expired_and_revoked_records() {
    let mut ent = entitlement();
    ent.expires_at = Some(NOW);
    assert_eq!(ent.authorize("mock-a", NOW), Err(AuthError::Expired));
    assert_eq!(ent.authorize("mock-a", NOW - 1), Ok(()));
    ent.status = AuthStatus::Revoked;
    assert_eq!(ent.authorize("mock-a", NOW - 1), Err(AuthError::Revoked));
    ent.status = AuthStatus::Expired;
    assert_eq!(ent.authorize("mock-a", 0), Err(AuthError::Expired));
}

#[test]
fn resolve_binary_finds_a_regular_file_on_the_search_path() {
    let (bin, other) = (Tmp::new("bin"), Tmp::new("other"));
    let mock = write_mock(&bin.0, &Behavior::Reply("ok", 0));
    let path = std::env::join_paths([&other.0, &bin.0]).unwrap();
    assert_eq!(
        resolve_binary(&MOCK, &path, &[]).unwrap(),
        mock.canonicalize().unwrap()
    );
}

#[test]
fn resolve_binary_refuses_missing_directory_workspace_home_and_relative_entries() {
    let (bin, empty, work) = (Tmp::new("bin"), Tmp::new("empty"), Tmp::new("work"));
    let search = |dir: &Path| std::env::join_paths([dir]).unwrap();
    assert!(resolve_binary(&MOCK, &search(&empty.0), &[]).is_err());
    let dir_bin = Tmp::new("dirbin");
    let dir_name = if cfg!(windows) {
        "mockcli.cmd"
    } else {
        "mockcli"
    };
    fs::create_dir(dir_bin.0.join(dir_name)).unwrap();
    assert!(resolve_binary(&MOCK, &search(&dir_bin.0), &[]).is_err());
    write_mock(&work.0, &Behavior::Reply("ok", 0));
    let err = resolve_binary(&MOCK, &search(&work.0), std::slice::from_ref(&work.0)).unwrap_err();
    assert!(matches!(err, AppError::Config(_)), "{err}");
    let nested = work.0.join("sub");
    fs::create_dir(&nested).unwrap();
    write_mock(&nested, &Behavior::Reply("ok", 0));
    assert!(resolve_binary(&MOCK, &search(&nested), std::slice::from_ref(&work.0)).is_err());
    write_mock(&bin.0, &Behavior::Reply("ok", 0));
    assert!(resolve_binary(&MOCK, &search(&bin.0), std::slice::from_ref(&work.0)).is_ok());
    assert!(resolve_binary(&MOCK, std::ffi::OsStr::new("."), &[]).is_err());
}

#[test]
fn status_inspection_runs_the_fixed_status_argument() {
    let dir = Tmp::new("status");
    let mock = write_mock(&dir.0, &Behavior::Reply("logged-in", 0));
    inspect_status(&MOCK, &mock, LONG, &CancelFlag::new()).unwrap();
    assert_eq!(dir.read("calls.txt").unwrap().trim(), "status");
}

#[test]
fn a_failing_status_is_refused_without_echoing_the_cli_output() {
    let dir = Tmp::new("badstatus");
    let mock = write_mock(&dir.0, &Behavior::Reply(PLANT, 3));
    let err = inspect_status(&MOCK, &mock, LONG, &CancelFlag::new()).unwrap_err();
    assert!(!format!("{err} {err:?}").contains(PLANT));
}

#[test]
fn a_turn_returns_the_reply_redacts_planted_secrets_and_sends_the_prompt_on_stdin() {
    let dir = Tmp::new("turn");
    let mock = write_mock(&dir.0, &Behavior::Reply(PLANT, 0));
    let ent = entitlement();
    let reply = authorized_turn(&request(&ent, &mock, "mock-large"), &CancelFlag::new()).unwrap();
    assert!(reply.contains("[REDACTED"), "{reply}");
    assert!(!reply.contains(PLANT));
    assert_eq!(
        dir.read("calls.txt").unwrap().trim(),
        "turn --model mock-large"
    );
    assert!(dir
        .read("prompt.txt")
        .unwrap()
        .contains("hello from athena"));
}

#[test]
fn a_plain_reply_comes_back_unchanged() {
    let dir = Tmp::new("plain");
    let mock = write_mock(&dir.0, &Behavior::Reply("hello-back", 0));
    let ent = entitlement();
    let reply = authorized_turn(&request(&ent, &mock, "mock-a"), &CancelFlag::new()).unwrap();
    assert_eq!(reply, "hello-back");
}

#[test]
fn a_nonzero_exit_is_an_error_that_never_echoes_the_output() {
    let dir = Tmp::new("exit");
    let mock = write_mock(&dir.0, &Behavior::Reply(PLANT, 7));
    let ent = entitlement();
    let err = authorized_turn(&request(&ent, &mock, "mock-a"), &CancelFlag::new()).unwrap_err();
    assert!(matches!(err, AppError::Runtime(_)));
    assert!(!format!("{err} {err:?}").contains(PLANT));
}

pub(crate) fn assert_killed(dir: &Tmp) {
    std::thread::sleep(Duration::from_millis(6800));
    assert!(
        dir.read("finished.txt").is_none(),
        "the child outlived the run"
    );
}

#[test]
fn a_timeout_refuses_and_kills_the_child() {
    let dir = Tmp::new("timeout");
    let mock = write_mock(&dir.0, &Behavior::Sleep);
    let ent = entitlement();
    let mut req = request(&ent, &mock, "mock-a");
    req.timeout = SHORT;
    let err = authorized_turn(&req, &CancelFlag::new()).unwrap_err();
    assert!(
        matches!(&err, AppError::Runtime(m) if m.contains("timed out")),
        "{err}"
    );
    assert_killed(&dir);
}

#[test]
fn cancellation_during_the_run_refuses_and_kills_the_child() {
    let dir = Tmp::new("cancel");
    let mock = write_mock(&dir.0, &Behavior::Sleep);
    let ent = entitlement();
    let cancel = CancelFlag::new();
    let trip = cancel.clone();
    let handle = std::thread::spawn(move || {
        std::thread::sleep(SHORT);
        trip.cancel();
    });
    let err = authorized_turn(&request(&ent, &mock, "mock-a"), &cancel).unwrap_err();
    handle.join().unwrap();
    assert!(matches!(err, AppError::Cancelled));
    assert_killed(&dir);
}

const OVERFLOW_ERROR: &str = "the official CLI sent too much output";
/// Far above any honest kill, far below the 90 s the flood is allowed.
const KILL_BOUND: Duration = Duration::from_secs(40);

fn assert_overflow_refused(behavior: &Behavior, label: &str) {
    let dir = Tmp::new(label);
    let mock = write_mock(&dir.0, behavior);
    let ent = entitlement();
    let started = std::time::Instant::now();
    let err = authorized_turn(&request(&ent, &mock, "mock-a"), &CancelFlag::new()).unwrap_err();
    assert!(started.elapsed() < KILL_BOUND, "{:?}", started.elapsed());
    assert!(
        matches!(&err, AppError::Runtime(m) if m == OVERFLOW_ERROR),
        "{err}"
    );
    assert!(
        !format!("{err} {err:?}").contains("aaaa"),
        "output was echoed"
    );
}

#[test]
fn a_child_that_keeps_writing_past_the_cap_is_killed_with_a_fixed_error() {
    assert_overflow_refused(&Behavior::Flood, "flood");
}

#[test]
fn a_child_that_exits_zero_after_overflowing_is_refused_not_truncated() {
    assert_overflow_refused(&Behavior::FloodThenExit, "floodexit");
}

#[test]
fn a_child_that_never_reads_a_large_prompt_is_still_killed_on_timeout() {
    let dir = Tmp::new("deafchild");
    let mock = write_mock(&dir.0, &Behavior::Sleep);
    let ent = entitlement();
    let big = "p".repeat(2 * 1024 * 1024);
    let mut req = request(&ent, &mock, "mock-a");
    req.prompt = &big;
    req.timeout = SHORT;
    let started = std::time::Instant::now();
    let err = authorized_turn(&req, &CancelFlag::new()).unwrap_err();
    assert!(started.elapsed() < KILL_BOUND, "{:?}", started.elapsed());
    assert!(
        matches!(&err, AppError::Runtime(m) if m.contains("timed out")),
        "{err}"
    );
    assert_killed(&dir);
}

#[test]
fn cancellation_returns_within_a_bound_of_the_signal() {
    let dir = Tmp::new("cancelbound");
    let mock = write_mock(&dir.0, &Behavior::Sleep);
    let ent = entitlement();
    let cancel = CancelFlag::new();
    let tripped = std::sync::Arc::new(std::sync::Mutex::new(None));
    let (trip, when) = (cancel.clone(), std::sync::Arc::clone(&tripped));
    let handle = std::thread::spawn(move || {
        std::thread::sleep(SHORT);
        *when.lock().unwrap() = Some(std::time::Instant::now());
        trip.cancel();
    });
    let err = authorized_turn(&request(&ent, &mock, "mock-a"), &cancel).unwrap_err();
    let returned = std::time::Instant::now();
    handle.join().unwrap();
    assert!(matches!(err, AppError::Cancelled));
    let signalled = tripped.lock().unwrap().expect("signalled");
    assert!(returned.duration_since(signalled) < Duration::from_secs(5));
}

#[test]
fn a_refused_entitlement_starts_no_subprocess() {
    let dir = Tmp::new("norun");
    let mock = write_mock(&dir.0, &Behavior::Reply("ok", 0));
    let cancel = CancelFlag::new();
    let ok = entitlement();
    let outside = authorized_turn(&request(&ok, &mock, "gpt-9"), &cancel).unwrap_err();
    assert!(outside.to_string().contains("not entitled"), "{outside}");
    let mut revoked = entitlement();
    revoked.status = AuthStatus::Revoked;
    assert!(authorized_turn(&request(&revoked, &mock, "mock-a"), &cancel).is_err());
    let mut expired = entitlement();
    expired.expires_at = Some(NOW - 1);
    assert!(authorized_turn(&request(&expired, &mock, "mock-a"), &cancel).is_err());
    assert!(dir.read("calls.txt").is_none(), "a subprocess was started");
}

#[test]
fn the_child_environment_carries_no_athena_key_or_token_variable() {
    std::env::set_var("ATHENA_SUBTEST_PLANT", PLANT);
    std::env::set_var("SUBTEST_PLANT_API_KEY", PLANT);
    std::env::set_var("SUBTEST_PLANT_TOKEN", PLANT);
    let dir = Tmp::new("env");
    let mock = write_mock(&dir.0, &Behavior::Reply("ok", 0));
    let ent = entitlement();
    authorized_turn(&request(&ent, &mock, "mock-a"), &CancelFlag::new()).unwrap();
    let env = dir.read("env.txt").unwrap().to_ascii_uppercase();
    assert!(
        !env.contains("ATHENA_"),
        "an ATHENA_ variable reached the child"
    );
    assert!(
        !env.contains("SUBTEST_PLANT"),
        "a planted variable reached the child"
    );
    assert!(!env.contains(&PLANT.to_ascii_uppercase()));
    assert!(env.contains("PATH="), "the scrub removed too much");
}

#[test]
fn nothing_secret_appears_in_entitlement_debug_display_or_json() {
    let ent = entitlement();
    let json = serde_json::to_string(&ent).unwrap();
    let back: SubscriptionEntitlement = serde_json::from_str(&json).unwrap();
    assert_eq!(back, ent);
    let shown = format!(
        "{ent:?} {json} {} {:?}",
        AuthError::UnsupportedOperation,
        AuthError::UnsupportedEntitlement
    );
    assert!(!shown.contains(PLANT));
    assert_eq!(
        AuthError::UnsupportedOperation.to_string(),
        "operation is not supported for subscription accounts"
    );
    assert_eq!(
        AuthError::UnsupportedEntitlement.to_string(),
        "model is not entitled by this subscription"
    );
}

#[test]
fn codex_and_gemini_listings_show_concrete_names_filtered_by_entitlement() {
    use super::subscription::{listed_models, ADAPTERS};
    let mut ent = entitlement();
    let openai = AuthProviderId::new("openai").unwrap();
    ent.models = vec!["gpt-*".into()];
    assert_eq!(
        listed_models(&ADAPTERS, &openai, &ent),
        ["gpt-5.5", "gpt-5.3-codex"]
    );
    ent.models = vec!["gpt-5.5".into()];
    assert_eq!(listed_models(&ADAPTERS, &openai, &ent), ["gpt-5.5"]);

    let gemini = AuthProviderId::new("gemini").unwrap();
    ent.models = vec!["gemini-2.5-*".into()];
    let listed = listed_models(&ADAPTERS, &gemini, &ent);
    assert_eq!(
        listed,
        [
            "gemini-2.5-pro",
            "gemini-2.5-flash",
            "gemini-2.5-flash-lite"
        ]
    );
    assert!(listed.iter().all(|m| !m.contains('*')), "{listed:?}");
    ent.models = vec!["claude-*".into()];
    assert!(listed_models(&ADAPTERS, &gemini, &ent).is_empty());
}
