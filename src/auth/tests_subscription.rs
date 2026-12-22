//! Subscription adapter tests. Every CLI here is a mock written into an isolated temp directory:
//! a `.cmd` file on Windows, a `/bin/sh` script on Unix (the Unix branch of `script` is
//! compiled only there). No vendor CLI, network or live account is involved.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use super::subscription::{
    adapter_for, authorized_turn, canonical_provider, ensure_login_file, failure_detail,
    inspect_status, login_file_present, resolve_binary, unsupported_provider, AuthCapabilities,
    CliAdapter, SubscriptionEntitlement, TurnRequest, ADAPTERS, STATUS_TIMEOUT,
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
    login_file: None,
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
    /// Records its call, prints `text` on stderr and exits with `code`.
    Fail(&'static str, u8),
}

/// A CLI's stderr reason that carries a secret-shaped token.
const FAIL_TEXT: &str = "quota-exceeded key=sk-test-PLANTED-SUBSCRIPTION-0001";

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
        Behavior::Fail(text, code) => format!("{record}echo {text} 1>&2\r\nexit /b {code}\r\n"),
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
        Behavior::Fail(text, code) => format!("{record}echo {text} >&2\nexit {code}\n"),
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

#[test]
fn a_failing_turn_surfaces_the_cli_reason_with_secrets_redacted() {
    assert!(FAIL_TEXT.contains(PLANT));
    let dir = Tmp::new("stderr-turn");
    let mock = write_mock(&dir.0, &Behavior::Fail(FAIL_TEXT, 4));
    let ent = entitlement();
    let err = authorized_turn(&request(&ent, &mock, "mock-a"), &CancelFlag::new()).unwrap_err();
    let shown = format!("{err} {err:?}");
    assert!(shown.contains("quota-exceeded"), "{shown}");
    assert!(shown.contains("[REDACTED"), "{shown}");
    assert!(!shown.contains(PLANT), "{shown}");
}

#[test]
fn a_failing_status_names_the_missing_login_and_the_redacted_reason() {
    let dir = Tmp::new("stderr-status");
    let mock = write_mock(&dir.0, &Behavior::Fail(FAIL_TEXT, 1));
    let err = inspect_status(&MOCK, &mock, LONG, &CancelFlag::new()).unwrap_err();
    let shown = format!("{err} {err:?}");
    assert!(matches!(err, AppError::Config(_)), "{shown}");
    assert!(shown.contains("no active login"), "{shown}");
    assert!(shown.contains("quota-exceeded"), "{shown}");
    assert!(!shown.contains(PLANT), "{shown}");
}

#[test]
fn failure_detail_drops_a_cut_line_flattens_controls_and_bounds_length() {
    let cut = format!("reason one\n{}", &PLANT[..12]);
    assert_eq!(failure_detail(&cut, true), ": reason one");
    assert_eq!(failure_detail(&PLANT[..12], true), "");
    assert_eq!(failure_detail("  \n ", false), "");
    let flat = failure_detail("a\u{1b}[31mb\r\nc", false);
    assert!(!flat.chars().any(char::is_control), "{flat:?}");
    let long = failure_detail(&"x".repeat(5000), false);
    assert_eq!(long.chars().count(), 2 + 512);
}

#[test]
fn provider_aliases_map_to_canonical_ids_and_unknown_names_list_the_valid_ones() {
    assert_eq!(canonical_provider("google"), "gemini");
    assert_eq!(canonical_provider("claude"), "anthropic");
    assert_eq!(canonical_provider("codex"), "openai");
    assert_eq!(canonical_provider("gemini"), "gemini");
    assert_eq!(canonical_provider("mistral"), "mistral");
    assert!(adapter_for(&ADAPTERS, &pid(canonical_provider("google"))).is_ok());
    let msg = unsupported_provider("mistral").to_string();
    for name in [
        "claude",
        "anthropic",
        "codex",
        "openai",
        "gemini",
        "google",
        "mistral",
    ] {
        assert!(msg.contains(name), "{msg}");
    }
}

#[test]
fn gemini_is_offered_and_its_login_is_the_sign_in_file_existing() {
    let gemini = adapter_for(&ADAPTERS, &pid("gemini")).unwrap();
    assert!(
        gemini.signin.is_some(),
        "/connect offers only CLIs with a sign-in"
    );
    let login = gemini.login_file.as_ref().unwrap();
    let home = Tmp::new("gemini-home");
    let root = home.0.to_string_lossy().into_owned();
    let via_var = |name: &str| (name == "GEMINI_CLI_HOME").then(|| root.clone());
    let via_home = |name: &str| (name == "HOME").then(|| root.clone());
    let nothing = |_: &str| None;
    // An API key in the environment is not a subscription login.
    let key_only = |name: &str| (name == "GEMINI_API_KEY").then(|| "planted".to_owned());
    for env in [
        &via_var as &dyn Fn(&str) -> Option<String>,
        &via_home,
        &nothing,
        &key_only,
    ] {
        assert!(!login_file_present(login, env));
        assert!(ensure_login_file(gemini, env).is_err());
    }
    fs::create_dir_all(home.0.join(".gemini")).unwrap();
    fs::write(home.0.join(".gemini/oauth_creds.json"), "not read").unwrap();
    assert!(login_file_present(login, &via_var));
    assert!(ensure_login_file(gemini, &via_home).is_ok());
    assert!(
        ensure_login_file(&MOCK, &nothing).is_ok(),
        "no file: the status command decides"
    );
}

/// Runs a real installed CLI's status command with every home and config variable pointed at an
/// empty temp directory. `None` when the CLI is not installed.
fn logged_out_status(provider: &str) -> Option<(Option<i32>, String)> {
    let adapter = adapter_for(&ADAPTERS, &pid(provider)).unwrap();
    let search = std::env::var_os("PATH").unwrap_or_default();
    let binary = resolve_binary(adapter, &search, &[]).ok()?;
    let home = Tmp::new(&format!("loggedout-{provider}"));
    let mut cmd = std::process::Command::new(&binary);
    cmd.args(adapter.status_args);
    for var in [
        "HOME",
        "USERPROFILE",
        "APPDATA",
        "LOCALAPPDATA",
        "CLAUDE_CONFIG_DIR",
        "CODEX_HOME",
        "XDG_CONFIG_HOME",
        "XDG_STATE_HOME",
        "XDG_CACHE_HOME",
    ] {
        cmd.env(var, &home.0);
    }
    let done =
        crate::tools::process::run_program(cmd, String::new(), STATUS_TIMEOUT, &CancelFlag::new())
            .unwrap_or_else(|_| panic!("`{}` did not finish", adapter.binary));
    Some((
        done.code,
        failure_detail(&done.stderr, done.stderr_truncated),
    ))
}

#[test]
fn installed_claude_and_codex_report_logged_out_in_an_empty_home() {
    for provider in ["anthropic", "openai"] {
        match logged_out_status(provider) {
            None => eprintln!("skipped: no {provider} CLI on PATH"),
            Some((code, detail)) => {
                assert_ne!(
                    code,
                    Some(0),
                    "{provider} status passed with no sign-in: {detail}"
                );
            }
        }
    }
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

#[test]
fn failure_detail_redacts_a_key_split_by_escapes_or_invisible_characters() {
    for text in [
        "key \u{1b}[31msk-fake0000abcd1111\u{1b}[0m",
        "key sk-fake\u{1b}[0m0000abcd1111",
        "key sk-fake\u{9b}0m0000abcd1111",
        "key sk-fake\u{1b}]8;;http://x\u{7}0000abcd1111",
        "key sk-fake\u{1b}]0;title\u{1b}\\0000abcd1111",
        "key sk-fake\u{1b}(B0000abcd1111",
        "key sk-fake\u{1b}0000abcd1111",
        "key sk-fake\u{8}\u{0}0000abcd1111",
        "key sk-\u{200b}fake0000abcd1111",
        "key sk-\u{202e}fake\u{2066}0000\u{feff}abcd1111",
    ] {
        let shown = failure_detail(text, false);
        assert!(shown.starts_with(": key [REDACTED"), "{text:?} -> {shown}");
        assert!(!shown.contains("0000abcd"), "{text:?} -> {shown}");
    }
}

#[test]
fn failure_detail_masks_a_bearer_token_and_withholds_what_follows_a_redaction() {
    let shown = failure_detail("sent bEaReR abc123def456 to host", false);
    assert_eq!(shown, ": sent bEaReR [REDACTED]");
    let shown = failure_detail("Bearer\n  abc123def456\nmore", false);
    assert!(
        !shown.contains("abc123") && !shown.contains("more"),
        "{shown}"
    );
    let shown = failure_detail("bad key sk-fake0000abcd\n1111zzzz tail", false);
    assert!(shown.starts_with(": bad key [REDACTED"), "{shown}");
    assert!(
        shown.ends_with(']') && !shown.contains("1111zzzz"),
        "{shown}"
    );
    let shown = failure_detail("Bearer sk-fake0000abcd1111 tail", false);
    assert!(
        shown.starts_with(": Bearer [REDACTED") && shown.ends_with(']'),
        "{shown}"
    );
    assert_eq!(failure_detail("no bearer", false), ": no bearer");
}

#[test]
fn provider_aliases_ignore_case() {
    assert_eq!(canonical_provider("Claude"), "anthropic");
    assert_eq!(canonical_provider("CODEX"), "openai");
    assert_eq!(canonical_provider("GooGle"), "gemini");
}

#[test]
fn an_empty_gemini_home_is_unset_and_the_refusal_names_the_expected_file() {
    let gemini = adapter_for(&ADAPTERS, &pid("gemini")).unwrap();
    let home = Tmp::new("gemini-empty");
    let root = home.0.to_string_lossy().into_owned();
    let env = |name: &str| match name {
        "GEMINI_CLI_HOME" => Some(String::new()),
        "HOME" => Some(root.clone()),
        _ => None,
    };
    let expected = home.0.join(".gemini").join("oauth_creds.json");
    let said = ensure_login_file(gemini, &env).unwrap_err().to_string();
    assert!(said.contains(&expected.display().to_string()), "{said}");
    assert!(said.contains("unverified"), "{said}");
    fs::create_dir_all(home.0.join(".gemini")).unwrap();
    fs::write(expected, "not read").unwrap();
    assert!(ensure_login_file(gemini, &env).is_ok());
}
