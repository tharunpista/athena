//! The `athena exec` and interactive loops with a subscription selected, driven through a mock
//! official CLI (see `auth::tests_subscription`: a `.cmd` file on Windows; the Unix scripts are
//! compiled only there). The kill tests below need the mock's child process tree to be killed,
//! which the shared `assert_killed` checks.

use std::io::Cursor;
use std::time::Duration;

use super::auth_subscription::{chat_turn, Seams};
use super::exec::{run_prepared, Target};
use super::interactive::{run_loop, ActiveModel, Connect, Settings};
use super::tests_auth_subscription::Rig;
use crate::auth::tests_subscription::{assert_killed, entitlement, Behavior, PLANT};
use crate::auth::{AccountId, AuthProviderId};
use crate::broker::CredentialBroker;
use crate::cli::{ModelRef, WorkMode};
use crate::config::{Config, ProviderEntry};
use crate::credentials::subscription as stored;
use crate::error::AppError;
use crate::sessions;

const SHORT: Duration = Duration::from_millis(400);
const PROMPT: &str = "hi there";
const BASE_URL: &str = "https://127.0.0.1:1/v1";
const SESSION: &str = "s1";

fn seed(rig: &Rig) {
    std::fs::write(rig.work.0.join("AGENTS.md"), "Use tabs.").unwrap();
    let ids = (
        AuthProviderId::new("mockprov").unwrap(),
        AccountId::new("work").unwrap(),
    );
    stored::save_entitlement(&rig.paths(), (&ids.0, &ids.1), &entitlement()).unwrap();
}

fn session_text(rig: &Rig) -> Option<String> {
    let file = rig.paths().sessions_dir.join(format!("{SESSION}.jsonl"));
    std::fs::read_to_string(file).ok()
}

fn assert_saved_without_secret(rig: &Rig) {
    let raw = session_text(rig).expect("the transcript was saved");
    assert!(!raw.contains(PLANT), "a secret reached the session file");
    let saved = sessions::load_session(&rig.paths().sessions_dir, SESSION).unwrap();
    let roles: Vec<_> = saved.iter().map(|m| m["role"].as_str().unwrap()).collect();
    assert_eq!(roles, ["user", "assistant"]);
    assert!(saved[0]["content"].as_str().unwrap().contains(PROMPT));
    assert!(saved[1]["content"].as_str().unwrap().contains("[REDACTED"));
}

/// The vendor CLI gets the system message as text, without rules for tools it is not sent.
fn assert_prompt_without_tool_rules(rig: &Rig) {
    let prompt = rig.bin.read("prompt.txt").unwrap().replace("\r\n", "\n");
    assert!(prompt.contains("\n\nsystem:\n| You are Athena"), "{prompt}");
    assert!(prompt.contains(PROMPT), "{prompt}");
    for absent in [
        "Tool rules",
        "Mode:",
        "shell",
        "Use tabs.",
        "project_instructions",
    ] {
        assert!(!prompt.contains(absent), "{absent}: {prompt}");
    }
}

fn exec(rig: &Rig, seams: &Seams, model: &str) -> (Result<(), AppError>, String) {
    let target = Target {
        config: Config {
            model: Some(ModelRef {
                provider: "mockprov".into(),
                model: model.into(),
            }),
            mode: WorkMode::Manual,
            max_turns: 4,
            timeout_secs: 5,
            providers: Default::default(),
        },
        model: ModelRef {
            provider: "mockprov".into(),
            model: model.into(),
        },
        base_url: BASE_URL.into(),
        paths: rig.paths(),
        cwd: rig.work.0.clone(),
    };
    let mut out = Vec::new();
    let session = (SESSION.to_owned(), Vec::new(), false);
    let result = run_prepared(&target, PROMPT, false, session, (&mut out, seams));
    (result, String::from_utf8(out).unwrap())
}

struct Repl {
    result: Result<(), AppError>,
    out: String,
    err: String,
}

fn interactive(rig: &Rig, seams: &Seams, model: &str) -> Repl {
    let paths = rig.paths();
    let http = crate::provider::Agents::new(5);
    let mut providers = std::collections::BTreeMap::new();
    providers.insert(
        "mockprov".to_owned(),
        ProviderEntry {
            base_url: BASE_URL.into(),
            device_url: None,
            token_url: None,
        },
    );
    let connect = Connect {
        providers,
        paths: &paths,
        http: &http,
        env: &|_| None,
        session_keys: Default::default(),
        subscription: None,
    };
    let broker = CredentialBroker::new();
    let settings = Settings {
        broker: &broker,
        root: &rig.work.0,
        mode: WorkMode::Manual,
        max_turns: 4,
        dir: &paths.sessions_dir,
        id: SESSION,
        prior: Vec::new(),
        cancel: &rig.cancel,
        connect: Some(connect),
        model: Some(ActiveModel {
            provider: "mockprov".into(),
            model: model.into(),
            base_url: BASE_URL.into(),
        }),
    };
    let chat = |target: &super::interactive::ChatTarget,
                messages: &_,
                on_delta: &mut dyn FnMut(&str) -> _| {
        let active = target.active;
        chat_turn(
            &paths,
            seams,
            (&active.provider, &active.model),
            messages,
            on_delta,
        )?
        .ok_or_else(|| AppError::Runtime("no subscription".into()))
    };
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let input = format!("{PROMPT}\n");
    let result = run_loop(
        &mut Cursor::new(input.into_bytes()),
        &mut out,
        &mut err,
        settings,
        chat,
        |_, _| Err(AppError::Runtime("no tools expected".into())),
    );
    Repl {
        result,
        out: String::from_utf8(out).unwrap(),
        err: String::from_utf8(err).unwrap(),
    }
}

fn trip_after_delay(rig: &Rig) -> std::thread::JoinHandle<()> {
    let trip = rig.cancel.clone();
    std::thread::spawn(move || {
        std::thread::sleep(SHORT);
        trip.cancel();
    })
}

#[test]
fn exec_prints_the_redacted_reply_and_saves_the_transcript() {
    let rig = Rig::new(&Behavior::Reply(PLANT, 0));
    seed(&rig);
    let (result, out) = exec(&rig, &rig.seams(), "mock-large");
    result.unwrap();
    assert!(out.contains("[REDACTED") && !out.contains(PLANT), "{out}");
    assert_prompt_without_tool_rules(&rig);
    assert_saved_without_secret(&rig);
}

#[test]
fn exec_refuses_an_unentitled_model_before_any_process_and_saves_nothing() {
    let rig = Rig::new(&Behavior::Reply("ok", 0));
    seed(&rig);
    let (result, out) = exec(&rig, &rig.seams(), "gpt-9");
    let err = result.unwrap_err();
    assert!(err.to_string().contains("not entitled"), "{err}");
    assert!(out.is_empty(), "{out}");
    assert!(rig.bin.read("calls.txt").is_none(), "a child was started");
    assert!(session_text(&rig).is_none());
}

/// Refuses `exec` for a stored entitlement that `change` has made unusable, before any child starts.
fn exec_refused_for(
    change: impl FnOnce(&mut crate::auth::subscription::SubscriptionEntitlement),
) -> AppError {
    let rig = Rig::new(&Behavior::Reply("ok", 0));
    let mut ent = entitlement();
    change(&mut ent);
    let ids = (
        AuthProviderId::new("mockprov").unwrap(),
        AccountId::new("work").unwrap(),
    );
    stored::save_entitlement(&rig.paths(), (&ids.0, &ids.1), &ent).unwrap();
    let (result, out) = exec(&rig, &rig.seams(), "mock-a");
    assert!(out.is_empty(), "{out}");
    assert!(rig.bin.read("calls.txt").is_none(), "a child was started");
    assert!(session_text(&rig).is_none());
    result.unwrap_err()
}

#[test]
fn exec_refuses_an_expired_subscription_before_any_process() {
    let err = exec_refused_for(|ent| ent.expires_at = Some(1));
    assert!(err.to_string().contains("expired"), "{err}");
}

#[test]
fn exec_refuses_a_revoked_subscription_before_any_process() {
    let err = exec_refused_for(|ent| ent.status = crate::auth::AuthStatus::Revoked);
    assert!(err.to_string().contains("revoked"), "{err}");
}

#[test]
fn exec_cancelled_mid_turn_kills_the_child_and_saves_nothing() {
    let rig = Rig::new(&Behavior::Sleep);
    seed(&rig);
    let handle = trip_after_delay(&rig);
    let (result, _) = exec(&rig, &rig.seams(), "mock-a");
    handle.join().unwrap();
    assert!(matches!(result, Err(AppError::Cancelled)), "{result:?}");
    assert!(session_text(&rig).is_none());
    assert_killed(&rig.bin);
}

#[test]
fn exec_timeout_kills_the_child_and_saves_nothing() {
    let rig = Rig::new(&Behavior::Sleep);
    seed(&rig);
    let seams = Seams {
        turn_timeout: SHORT,
        ..rig.seams()
    };
    let (result, _) = exec(&rig, &seams, "mock-a");
    let err = result.unwrap_err();
    assert!(err.to_string().contains("timed out"), "{err}");
    assert!(session_text(&rig).is_none());
    assert_killed(&rig.bin);
}

#[test]
fn interactive_prints_the_redacted_reply_and_saves_the_transcript() {
    let rig = Rig::new(&Behavior::Reply(PLANT, 0));
    seed(&rig);
    let repl = interactive(&rig, &rig.seams(), "mock-large");
    repl.result.unwrap();
    assert!(repl.out.contains("[REDACTED") && !repl.out.contains(PLANT));
    assert_prompt_without_tool_rules(&rig);
    assert!(!repl.err.contains(PLANT), "{}", repl.err);
    assert_saved_without_secret(&rig);
}

#[test]
fn a_subscription_turn_neither_reads_nor_reports_agents_md() {
    let rig = Rig::new(&Behavior::Reply("ok", 0));
    seed(&rig);
    std::fs::write(rig.work.0.join("AGENTS.md"), [0xff]).unwrap();
    let repl = interactive(&rig, &rig.seams(), "mock-a");
    repl.result.unwrap();
    assert!(repl.out.contains("ok"), "{}", repl.out);
    assert!(!repl.err.contains("AGENTS.md"), "{}", repl.err);
}

#[test]
fn interactive_refuses_an_unentitled_model_before_any_process_and_saves_nothing() {
    let rig = Rig::new(&Behavior::Reply("ok", 0));
    seed(&rig);
    let repl = interactive(&rig, &rig.seams(), "gpt-9");
    repl.result.unwrap();
    assert!(repl.err.contains("not entitled"), "{}", repl.err);
    assert!(rig.bin.read("calls.txt").is_none(), "a child was started");
    assert!(session_text(&rig).is_none());
}

#[test]
fn interactive_cancelled_mid_turn_kills_the_child_and_saves_nothing() {
    let rig = Rig::new(&Behavior::Sleep);
    seed(&rig);
    let handle = trip_after_delay(&rig);
    let repl = interactive(&rig, &rig.seams(), "mock-a");
    handle.join().unwrap();
    assert!(
        matches!(repl.result, Err(AppError::Cancelled)),
        "{:?}",
        repl.result
    );
    assert!(session_text(&rig).is_none());
    assert_killed(&rig.bin);
}

#[test]
fn interactive_timeout_reports_the_error_kills_the_child_and_saves_nothing() {
    let rig = Rig::new(&Behavior::Sleep);
    seed(&rig);
    let seams = Seams {
        turn_timeout: SHORT,
        ..rig.seams()
    };
    // A failed turn is reported on stderr and the session goes on (it then ends at EOF).
    let repl = interactive(&rig, &seams, "mock-a");
    repl.result.unwrap();
    assert!(repl.err.contains("timed out"), "{}", repl.err);
    assert!(session_text(&rig).is_none());
    assert_killed(&rig.bin);
}

#[test]
fn a_connect_made_subscription_routes_exec_through_the_cli_with_no_api_key() {
    let rig = Rig::new(&Behavior::Reply("from-the-cli", 0));
    super::interactive::subscription_tests::drive(
        &rig,
        "/connect
subscription
1
/exit
",
    );
    let (result, out) = exec(&rig, &rig.seams(), "mock-1");
    result.unwrap();
    assert!(out.contains("from-the-cli"), "{out}");
    assert!(rig
        .bin
        .read("calls.txt")
        .unwrap()
        .contains("turn --model mock-1"));
}

#[test]
fn a_resumed_long_session_is_trimmed_before_it_reaches_the_vendor_cli() {
    let rig = Rig::new(&Behavior::Reply("ok", 0));
    seed(&rig);
    // Short lines: the Windows mock reads stdin with `findstr`, which drops very long ones.
    let old = format!("OLDEST\n{}", "some words\n".repeat(16_000));
    let new = format!("NEWEST\n{}", "some words\n".repeat(16_000));
    let prior = vec![
        serde_json::json!({"role": "user", "content": "start"}),
        serde_json::json!({"role": "tool", "tool_call_id": "a", "content": old}),
        serde_json::json!({"role": "assistant", "content": null, "tool_calls": [{"id": "b"}]}),
        serde_json::json!({"role": "tool", "tool_call_id": "b", "content": new}),
    ];
    let target = Target {
        config: Config {
            model: None,
            mode: WorkMode::Manual,
            max_turns: 4,
            timeout_secs: 5,
            providers: Default::default(),
        },
        model: ModelRef {
            provider: "mockprov".into(),
            model: "mock-large".into(),
        },
        base_url: BASE_URL.into(),
        paths: rig.paths(),
        cwd: rig.work.0.clone(),
    };
    let session = (SESSION.to_owned(), prior, false);
    run_prepared(
        &target,
        PROMPT,
        false,
        session,
        (&mut Vec::new(), &rig.seams()),
    )
    .unwrap();
    let prompt = rig.bin.read("prompt.txt").unwrap().replace("\r\n", "\n");
    assert!(
        prompt.contains("tool:\n| [output removed to save space"),
        "not trimmed"
    );
    assert!(!prompt.contains("OLDEST") && prompt.contains("NEWEST"));
    assert!(session_text(&rig).unwrap().contains("OLDEST"));
}
