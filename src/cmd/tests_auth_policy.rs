//! `athena auth policy`: set, show and reset round-trip through the vault; bad input is a usage
//! error that never echoes it; a failed write leaves the previous policy in place.

use clap::Parser;

use super::auth_policy::run;
use crate::auth::policy::AuthMode;
use crate::auth::tests_subscription::Tmp;
use crate::cli::{AuthCommand, Cli, Command, PolicyCommand};
use crate::config::AppPaths;
use crate::credentials::policy as store;
use crate::error::AppError;

const SECRET: &str = "CHUNK11-SECRET-0001";

fn paths(home: &Tmp) -> AppPaths {
    crate::auth::tests_local::paths(&home.0)
}

fn parsed(args: &[&str]) -> PolicyCommand {
    let mut argv = vec!["athena", "auth", "policy"];
    argv.extend_from_slice(args);
    match Cli::try_parse_from(argv).unwrap().command {
        Some(Command::Auth {
            action: AuthCommand::Policy { action },
        }) => action,
        other => panic!("not a policy command: {other:?}"),
    }
}

fn say(paths: &AppPaths, args: &[&str]) -> Result<String, AppError> {
    let mut out = Vec::new();
    run(&parsed(args), paths, &mut out)?;
    Ok(String::from_utf8(out).unwrap())
}

#[test]
fn set_show_and_reset_round_trip_through_the_vault() {
    let home = Tmp::new("pol-cli");
    let p = paths(&home);
    assert!(say(&p, &["show"]).unwrap().contains("no policy stored"));
    assert_eq!(
        say(&p, &["show", "openai"]).unwrap(),
        "openai: any_configured (default)\n"
    );
    assert_eq!(
        say(&p, &["show", "ollama"]).unwrap(),
        "ollama: local_only (default)\n"
    );

    say(&p, &["set", "openai", "api_key_only"]).unwrap();
    assert_eq!(
        store::get(&p, "openai").unwrap(),
        Some(Ok(AuthMode::ApiKeyOnly))
    );
    assert_eq!(
        say(&p, &["show", "openai"]).unwrap(),
        "openai: api_key_only\n"
    );

    say(
        &p,
        &["set", "OpenAI", "preferred", "--allow", "api_key,oauth"],
    )
    .unwrap();
    assert_eq!(
        say(&p, &["show", "openai"]).unwrap(),
        "openai: preferred api_key,oauth2\n"
    );
    say(&p, &["set", "*", "oauth_only"]).unwrap();
    assert!(say(&p, &["show"]).unwrap().contains("*: oauth_only"));
    // The global default applies to a provider with nothing stored of its own.
    assert_eq!(
        say(&p, &["show", "groq"]).unwrap(),
        "groq: oauth_only (default)\n"
    );

    say(&p, &["reset", "openai"]).unwrap();
    say(&p, &["reset", "*"]).unwrap();
    assert_eq!(store::get(&p, "openai").unwrap(), None);
    assert_eq!(
        say(&p, &["show", "openai"]).unwrap(),
        "openai: any_configured (default)\n"
    );
    assert!(say(&p, &["reset", "openai"])
        .unwrap()
        .contains("already the default"));
}

#[test]
fn a_bad_mode_method_or_provider_is_a_usage_error_that_never_echoes_the_input() {
    let home = Tmp::new("pol-bad");
    let p = paths(&home);
    let bad: [&[&str]; 5] = [
        &["set", "openai", SECRET],
        &["set", "openai", "preferred", "--allow", SECRET],
        &["set", "openai", "preferred"],
        &["set", "openai", "api_key_only", "--allow", "api_key"],
        &["set", "CHUNK11 SECRET/0001", "api_key_only"],
    ];
    for args in bad {
        let err = say(&p, args).unwrap_err();
        assert!(matches!(err, AppError::Usage(_)), "{args:?}: {err:?}");
        let shown = format!("{err} {err:?}");
        assert!(!shown.contains("CHUNK11"), "{args:?}: {shown}");
    }
    assert!(store::list(&p).unwrap().is_empty(), "nothing was stored");
}

#[test]
fn local_only_is_refused_for_a_cloud_provider_and_the_old_policy_stays() {
    let home = Tmp::new("pol-cloud");
    let p = paths(&home);
    say(&p, &["set", "openai", "api_key_only"]).unwrap();
    for target in ["openai", "*"] {
        let err = say(&p, &["set", target, "local_only"]).unwrap_err();
        assert!(matches!(err, AppError::Usage(_)), "{err:?}");
    }
    assert_eq!(
        store::get(&p, "openai").unwrap(),
        Some(Ok(AuthMode::ApiKeyOnly))
    );
    assert!(say(&p, &["set", "ollama", "local_only"]).is_ok());
}

#[test]
fn a_failed_write_leaves_the_previous_policy_and_reset_repairs_a_damaged_one() {
    let home = Tmp::new("pol-atomic");
    let p = paths(&home);
    say(&p, &["set", "openai", "api_key_only"]).unwrap();
    say(&p, &["set", "groq", "oauth_only"]).unwrap();
    store::corrupt_for_test(&p, "openai");
    // The write fails on the damaged entry and changes nothing: the entry is still the damaged
    // one, and the other provider's policy is untouched.
    let err = say(&p, &["set", "openai", "oauth_only"]).unwrap_err();
    assert!(matches!(err, AppError::Config(_)), "{err:?}");
    assert!(matches!(store::get(&p, "openai").unwrap(), Some(Err(_))));
    assert_eq!(
        store::get(&p, "groq").unwrap(),
        Some(Ok(AuthMode::OAuthOnly))
    );
    let shown = say(&p, &["show", "openai"]).unwrap();
    assert!(
        shown.contains("unreadable") && shown.contains("policy reset openai"),
        "{shown}"
    );
    // Only an explicit reset repairs it.
    say(&p, &["reset", "openai"]).unwrap();
    say(&p, &["set", "openai", "oauth_only"]).unwrap();
    assert_eq!(
        store::get(&p, "openai").unwrap(),
        Some(Ok(AuthMode::OAuthOnly))
    );
}

#[test]
fn the_policy_lives_only_in_the_encrypted_vault() {
    let home = Tmp::new("pol-vault");
    let p = paths(&home);
    say(&p, &["set", "openai", "api_key_only"]).unwrap();
    let raw = std::fs::read(home.0.join("credentials.vault")).unwrap();
    assert!(!String::from_utf8_lossy(&raw).contains("api_key_only"));
    assert!(!home.0.join("config.toml").exists());
}
