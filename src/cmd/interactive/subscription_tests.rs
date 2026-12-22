//! `/connect` with a subscription through a mock official CLI (see `auth::tests_subscription`).
//! No vendor CLI, network or account is involved.

use std::io::Cursor;

use super::*;
use crate::auth::subscription::CliAdapter;
use crate::auth::tests_subscription::{Behavior, Tmp, PLANT};
use crate::auth::{AuthProviderId, AuthStatus};
use crate::cmd::auth_subscription::Seams;
use crate::cmd::tests_auth_subscription::Rig;
use crate::config::ProviderEntry;
use crate::credentials::subscription as stored;

const OFFER: &str = "subscription (no API key needed)";
const SIGN_IN: &str = "mockcli login";

pub(in crate::cmd) struct Said {
    pub out: String,
    pub err: String,
}

/// Runs the REPL on `input` with `/connect` looking for CLIs through `seams`; a chat turn goes to
/// the subscription route, as in the real loop. No API key exists anywhere.
fn drive_with(rig: &Rig, seams: &Seams, input: &str) -> Said {
    let paths = rig.paths();
    let http = provider::Agents::new(5);
    let mut providers = BTreeMap::new();
    providers.insert(
        "mockprov".to_owned(),
        ProviderEntry {
            base_url: "https://127.0.0.1:1/v1".into(),
            device_url: None,
            token_url: None,
        },
    );
    let connect = Connect {
        providers,
        paths: &paths,
        http: &http,
        env: &|_| None,
        session_keys: BTreeMap::new(),
        subscription: Some(seams),
    };
    let broker = CredentialBroker::new();
    let settings = Settings {
        broker: &broker,
        root: &rig.work.0,
        mode: WorkMode::Manual,
        max_turns: 4,
        dir: &paths.sessions_dir,
        id: "s1",
        prior: Vec::new(),
        cancel: &rig.cancel,
        model: None,
        connect: Some(connect),
    };
    let chat = |target: &ChatTarget, messages: &_, on_delta: &mut dyn FnMut(&str) -> _| {
        let active = target.active;
        let model = (&*active.provider, &*active.model);
        auth_subscription::chat_turn(&paths, seams, model, messages, on_delta)?
            .ok_or_else(|| AppError::Runtime("no subscription".into()))
    };
    let (mut out, mut err) = (Vec::new(), Vec::new());
    run_loop(
        &mut Cursor::new(input.as_bytes().to_vec()),
        &mut out,
        &mut err,
        settings,
        chat,
        |_, _| Err(AppError::Runtime("no tools expected".into())),
    )
    .unwrap();
    Said {
        out: String::from_utf8(out).unwrap(),
        err: String::from_utf8(err).unwrap(),
    }
}

pub(in crate::cmd) fn drive(rig: &Rig, input: &str) -> Said {
    drive_with(rig, &rig.seams(), input)
}

const CONNECT_CLI: &str = "/connect\nsubscription\n1\n";

fn calls(rig: &Rig) -> String {
    rig.bin.read("calls.txt").unwrap_or_default()
}

fn selected(rig: &Rig) -> bool {
    let id = AuthProviderId::new("mockprov").unwrap();
    stored::selected(&rig.paths(), &id).unwrap().is_some()
}

#[test]
fn no_installed_cli_means_no_subscription_option() {
    let rig = Rig::new(&Behavior::Reply("ok", 0));
    let empty = Tmp::new("nocli");
    let path = std::env::join_paths([&empty.0]).unwrap();
    let seams = Seams {
        search_path: &path,
        ..rig.seams()
    };
    let said = drive_with(&rig, &seams, "/connect\nsubscription\n/exit\n");
    assert!(!said.out.contains(OFFER), "{}", said.out);
    assert!(said.err.contains("unknown provider choice"), "{}", said.err);
    assert!(!selected(&rig));
}

#[test]
fn an_installed_cli_is_offered_and_listed_by_name() {
    let rig = Rig::new(&Behavior::Reply("ok", 0));
    let said = drive(&rig, "/connect\nsubscription\n\n/exit\n");
    assert!(said.out.contains(OFFER), "{}", said.out);
    assert!(said.out.contains("mockcli"), "{}", said.out);
}

#[test]
fn a_cli_that_is_not_signed_in_prints_the_sign_in_command_and_records_nothing() {
    let rig = Rig::new(&Behavior::Reply(PLANT, 3));
    let said = drive(&rig, &format!("{CONNECT_CLI}/exit\n"));
    assert!(said.err.contains(SIGN_IN), "{}", said.err);
    assert!(!selected(&rig));
    assert!(stored::list_entitlements(&rig.paths()).unwrap().is_empty());
    assert_eq!(calls(&rig).trim(), "status", "only the status check ran");
    assert!(!said.out.contains(PLANT) && !said.err.contains(PLANT));
}

#[test]
fn an_unsigned_in_cli_never_receives_a_turn() {
    let rig = Rig::new(&Behavior::Reply("no", 3));
    let input = format!("{CONNECT_CLI}/model mockprov/mock-1\nhello\n/exit\n");
    drive(&rig, &input);
    assert!(!calls(&rig).contains("turn"), "{}", calls(&rig));
}

#[test]
fn a_signed_in_cli_is_recorded_selected_and_serves_a_turn_with_no_api_key() {
    let rig = Rig::new(&Behavior::Reply(PLANT, 0));
    let input = format!("{CONNECT_CLI}/model mockprov/mock-1\nhello\n/exit\n");
    let said = drive(&rig, &input);
    assert!(selected(&rig));
    let record = stored::list_entitlements(&rig.paths()).unwrap();
    assert_eq!(record[0].2.status, AuthStatus::Unverified);
    assert!(
        said.out.contains("use: athena -m mockprov/<model>"),
        "{}",
        said.out
    );
    assert!(!said.err.contains("no usable credential"), "{}", said.err);
    assert!(!said.err.contains("athena:"), "{}", said.err);
    assert!(
        calls(&rig).contains("turn --model mock-1"),
        "{}",
        calls(&rig)
    );
    assert!(
        said.out.contains("[REDACTED"),
        "the reply is the CLI's: {}",
        said.out
    );
    assert!(!said.out.contains(PLANT) && !said.err.contains(PLANT));
}

#[test]
fn models_lists_a_subscription_with_its_hints_and_claims_no_model_works() {
    let rig = Rig::new(&Behavior::Reply("ok", 0));
    let said = drive(&rig, &format!("{CONNECT_CLI}/models\n/exit\n"));
    assert!(said.out.contains("mockprov"), "{}", said.out);
    assert!(said.out.contains("mock-a, mock-large"), "{}", said.out);
    assert!(!said.out.contains("mock-*"), "{}", said.out);
    assert!(
        said.out.contains("subscription: use -m mockprov/<model>"),
        "{}",
        said.out
    );
    assert!(!said.out.contains("[verified"), "{}", said.out);
}

type Change = fn(&mut crate::auth::subscription::SubscriptionEntitlement);

/// Rewrites the stored entitlement, as a revocation or an expiry would.
fn alter(rig: &Rig, change: impl FnOnce(&mut crate::auth::subscription::SubscriptionEntitlement)) {
    let paths = rig.paths();
    let (provider, account, mut ent) = stored::list_entitlements(&paths).unwrap().remove(0);
    change(&mut ent);
    stored::save_entitlement(&paths, (&provider, &account), &ent).unwrap();
}

#[test]
fn model_refuses_an_unentitled_model_and_no_turn_runs() {
    let rig = Rig::new(&Behavior::Reply("ok", 0));
    let input = format!("{CONNECT_CLI}/model mockprov/gpt-9\nhello\n/exit\n");
    let said = drive(&rig, &input);
    assert!(said.err.contains("not entitled"), "{}", said.err);
    // The model activated by /connect stays; the refused one never reaches the CLI.
    assert!(!calls(&rig).contains("gpt-9"), "{}", calls(&rig));
    assert!(
        calls(&rig).contains("turn --model mock-a"),
        "{}",
        calls(&rig)
    );
}

#[test]
fn connect_activates_the_first_entitled_model_so_chat_works_at_once() {
    let rig = Rig::new(&Behavior::Reply("ok", 0));
    let said = drive(&rig, &format!("{CONNECT_CLI}hello\n/exit\n"));
    assert!(
        said.err.contains("active model: mockprov/mock-a"),
        "{}",
        said.err
    );
    assert!(
        calls(&rig).contains("turn --model mock-a"),
        "{}",
        calls(&rig)
    );
    assert!(
        !rig.paths().config_file.exists(),
        "the saved default was written"
    );
}

#[test]
fn model_refuses_a_revoked_or_expired_subscription() {
    let cases: [(Change, &str); 2] = [
        (|e| e.status = AuthStatus::Revoked, "revoked"),
        (|e| e.expires_at = Some(1), "expired"),
    ];
    for (change, word) in cases {
        let rig = Rig::new(&Behavior::Reply("ok", 0));
        drive(&rig, &format!("{CONNECT_CLI}/exit\n"));
        alter(&rig, change);
        let said = drive(&rig, "/model mockprov/mock-1\nhello\n/exit\n");
        assert!(said.err.to_lowercase().contains(word), "{}", said.err);
        assert!(!calls(&rig).contains("turn"), "{}", calls(&rig));
    }
}

#[test]
fn model_refuses_an_unregistered_provider_id() {
    let rig = Rig::new(&Behavior::Reply("ok", 0));
    let said = drive(&rig, "/model nosuch/m\nhello\n/exit\n");
    assert!(said.err.contains("athena:"), "{}", said.err);
    assert!(said.err.contains("no model selected"), "{}", said.err);
    assert!(!calls(&rig).contains("turn"), "{}", calls(&rig));
}

#[test]
fn refresh_models_lists_a_subscription_offline_without_a_key() {
    let rig = Rig::new(&Behavior::Reply("ok", 0));
    let said = drive(&rig, &format!("{CONNECT_CLI}/refresh-models\n/exit\n"));
    assert!(said.out.contains("mockprov (subscription)"), "{}", said.out);
    assert!(said.out.contains("mock-a, mock-large"), "{}", said.out);
    assert!(!said.out.contains("mock-*"), "{}", said.out);
    assert!(!said.err.contains("no providers connected"), "{}", said.err);
    assert!(!said.err.contains("NoCredential"), "{}", said.err);
}

#[test]
fn connect_models_refresh_model_then_a_turn_is_one_flow() {
    let rig = Rig::new(&Behavior::Reply("pong", 0));
    let input =
        format!("{CONNECT_CLI}/models\n/refresh-models\n/model mockprov/mock-1\nping\n/exit\n");
    let said = drive(&rig, &input);
    assert!(said.out.contains("pong"), "{}", said.out);
    assert!(
        calls(&rig).contains("turn --model mock-1"),
        "{}",
        calls(&rig)
    );
}

#[test]
fn the_cli_picker_accepts_a_provider_id_or_alias_as_well_as_the_binary_name() {
    static ANTHROPIC: CliAdapter = CliAdapter {
        provider: "anthropic",
        binary: "mockcli",
        status_args: &["status"],
        turn_args: &["turn"],
        model_flag: Some("--model"),
        signin: Some("mockcli login"),
        models: &["mock-*"],
        known: &["mock-a"],
        login_file: None,
    };
    for answer in ["mockcli", "anthropic", "claude", "Claude"] {
        let rig = Rig::new(&Behavior::Reply("ok", 0));
        let seams = Seams {
            adapters: std::slice::from_ref(&ANTHROPIC),
            ..rig.seams()
        };
        let input = format!("/connect\nsubscription\n{answer}\n/exit\n");
        let said = drive_with(&rig, &seams, &input);
        assert!(
            said.out.contains("connected anthropic/default"),
            "{answer}: {} {}",
            said.out,
            said.err
        );
    }
}
