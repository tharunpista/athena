//! Parsing behaviour of the command line. Process behaviour lives in `tests/`.

use super::*;
use clap::CommandFactory;

fn parse(line: &str) -> Result<Cli, clap::Error> {
    Cli::try_parse_from(line.split_whitespace())
}

fn ok(line: &str) -> Cli {
    parse(line).unwrap_or_else(|err| panic!("`{line}` should parse: {err}"))
}

fn exec_fields(cli: &Cli) -> (Option<&str>, bool, Option<u32>) {
    match &cli.command {
        Some(Command::Exec {
            prompt,
            json,
            max_turns,
        }) => (prompt.as_deref(), *json, *max_turns),
        other => panic!("expected exec, got {other:?}"),
    }
}

#[test]
fn definition_is_valid() {
    Cli::command().debug_assert();
}

#[test]
fn bare_exec_leaves_mode_and_model_unset() {
    let cli = ok("athena exec hi");
    assert_eq!(cli.mode, None);
    assert_eq!(cli.model, None);
    assert_eq!(exec_fields(&cli), (Some("hi"), false, None));
}

#[test]
fn global_flags_before_the_subcommand_are_set() {
    let cli = ok("athena --mode auto -m openai/gpt-4o exec hi");
    assert_eq!(cli.mode, Some(WorkMode::Auto));
    assert_eq!(
        cli.model,
        Some(ModelRef {
            provider: "openai".into(),
            model: "gpt-4o".into(),
        })
    );
    assert_eq!(exec_fields(&cli).0, Some("hi"));
}

#[test]
fn global_flags_after_the_subcommand_are_set() {
    let cli = ok("athena exec hi --mode plan --model=a/b --color never");
    assert_eq!(cli.mode, Some(WorkMode::Plan));
    assert_eq!(cli.model.map(|m| m.model), Some("b".to_string()));
    assert_eq!(ok("athena exec hi --color never").color, ColorChoice::Never);
}

#[test]
fn malformed_models_fail_to_parse() {
    for bad in ["foo", "/bar", "foo/"] {
        assert!(
            parse(&format!("athena -m {bad} doctor")).is_err(),
            "`{bad}` should be rejected"
        );
    }
}

#[test]
fn models_with_whitespace_or_control_characters_fail_to_parse() {
    for value in [" / ", "openai/gpt 4", " openai/gpt-4o", "openai/gpt\n4"] {
        assert!(
            Cli::try_parse_from(["athena", "-m", value, "doctor"]).is_err(),
            "{value:?} should be rejected"
        );
    }
}

#[test]
fn session_ids_that_look_like_paths_fail_to_parse() {
    assert!(parse("athena sessions export ../secret").is_err());
    assert!(parse("athena sessions delete ../../secret").is_err());
}

#[test]
fn model_keeps_slashes_after_the_first_separator() {
    let cli = ok("athena -m openrouter/meta/llama doctor");
    assert_eq!(
        cli.model,
        Some(ModelRef {
            provider: "openrouter".into(),
            model: "meta/llama".into(),
        })
    );
}

#[test]
fn resume_bare_means_latest_and_an_id_needs_equals() {
    assert_eq!(
        ok("athena --resume doctor").resume.as_deref(),
        Some("latest")
    );
    assert_eq!(
        ok("athena --resume=a1 doctor").resume.as_deref(),
        Some("a1")
    );
    assert_eq!(ok("athena doctor").resume, None);
    assert!(parse("athena --resume a1 doctor").is_err());
}

#[test]
fn resume_accepts_only_plain_session_ids() {
    for good in ["latest", "20261128-abc_1"] {
        assert_eq!(parse_session_id(good), Ok(good.to_string()));
        assert_eq!(
            ok(&format!("athena --resume={good} doctor"))
                .resume
                .as_deref(),
            Some(good)
        );
    }
    for bad in ["", "..", "../secret", "a/b", "a b", "a\\b", "."] {
        assert!(parse_session_id(bad).is_err(), "`{bad}` should be rejected");
        let argv = [
            "athena".to_string(),
            format!("--resume={bad}"),
            "doctor".into(),
        ];
        assert!(
            Cli::try_parse_from(argv).is_err(),
            "`{bad}` should not parse"
        );
    }
    assert!(parse_session_id("a/b").unwrap_err().contains("a/b"));
}

#[test]
fn no_color_counts_only_when_non_empty() {
    use std::ffi::OsStr;
    assert!(!no_color_requested(None));
    assert!(!no_color_requested(Some(OsStr::new(""))));
    assert!(no_color_requested(Some(OsStr::new("1"))));
    let auto = |raw: &str| {
        resolve_color(
            ColorChoice::Auto,
            true,
            no_color_requested(Some(OsStr::new(raw))),
            false,
        )
    };
    assert!(auto(""));
    assert!(!auto("1"));
}

#[test]
fn color_defaults_to_auto() {
    assert_eq!(ok("athena doctor").color, ColorChoice::Auto);
    assert_eq!(
        ok("athena --color always doctor").color,
        ColorChoice::Always
    );
}

#[test]
fn max_turns_is_optional_and_must_be_at_least_one() {
    assert_eq!(exec_fields(&ok("athena exec --max-turns 3 hi")).2, Some(3));
    for bad in ["0", "-1", "x", "4294967296"] {
        assert!(
            parse(&format!("athena exec --max-turns {bad} hi")).is_err(),
            "`{bad}` should be rejected"
        );
    }
}

#[test]
fn exec_prompt_is_optional_for_piped_input() {
    assert_eq!(exec_fields(&ok("athena exec --json")), (None, true, None));
}

#[test]
fn auth_oauth_subcommands_parse() {
    let login = "athena auth oauth login acme work --authorization-endpoint https://a.test/auth --token-endpoint https://a.test/token --client-id c1 --scope read --scope write --reauthorize";
    match ok(login).command {
        Some(Command::Auth {
            action:
                AuthCommand::Oauth {
                    action:
                        OauthCommand::Login {
                            scopes,
                            reauthorize,
                            revocation_endpoint,
                            ..
                        },
                },
        }) => {
            assert_eq!(scopes, ["read", "write"]);
            assert!(reauthorize && revocation_endpoint.is_none());
        }
        other => panic!("expected oauth login, got {other:?}"),
    }
    for sub in ["refresh", "revoke"] {
        assert!(parse(&format!("athena auth oauth {sub} acme work")).is_ok());
    }
    assert!(parse("athena auth oauth login acme work").is_err());
    let device = "athena auth oauth login acme work --device --device-endpoint https://a.test/dev --token-endpoint https://a.test/token --client-id c1";
    assert!(parse(device).is_ok());
    assert!(parse(&device.replace("--device-endpoint https://a.test/dev", "")).is_err());
    assert!(parse(&format!(
        "{device} --authorization-endpoint https://a.test/auth"
    ))
    .is_err());
    assert!(parse("athena auth oauth list").is_ok());
    assert!(parse("athena auth oauth remove acme work").is_ok());
}

#[test]
fn auth_subcommands_parse() {
    match ok("athena auth login nvidia --from-env NV_KEY").command {
        Some(Command::Auth {
            action: AuthCommand::Login { provider, from_env },
        }) => {
            assert_eq!(provider, "nvidia");
            assert_eq!(from_env.as_deref(), Some("NV_KEY"));
        }
        other => panic!("expected auth login, got {other:?}"),
    }
    assert!(matches!(
        ok("athena auth logout nvidia").command,
        Some(Command::Auth {
            action: AuthCommand::Logout { .. }
        })
    ));
    assert!(matches!(
        ok("athena auth status").command,
        Some(Command::Auth {
            action: AuthCommand::Status
        })
    ));
    assert!(parse("athena auth").is_err());
    assert!(parse("athena auth login").is_err());
}

#[test]
fn sessions_models_and_doctor_parse() {
    assert!(matches!(
        ok("athena sessions list").command,
        Some(Command::Sessions {
            action: SessionCommand::List
        })
    ));
    assert!(matches!(
        ok("athena sessions export s1").command,
        Some(Command::Sessions {
            action: SessionCommand::Export { .. }
        })
    ));
    assert!(matches!(
        ok("athena sessions delete s1").command,
        Some(Command::Sessions {
            action: SessionCommand::Delete { .. }
        })
    ));
    assert!(matches!(
        ok("athena models nvidia --refresh").command,
        Some(Command::Models { refresh: true, .. })
    ));
    assert!(matches!(ok("athena doctor").command, Some(Command::Doctor)));
    assert!(parse("athena sessions").is_err());
}

#[test]
fn no_subcommand_means_interactive() {
    assert!(ok("athena").command.is_none());
}

#[test]
fn unknown_words_and_values_are_rejected() {
    for line in [
        "athena connect x",
        "athena --mode yolo doctor",
        "athena --unknown-flag",
    ] {
        assert!(parse(line).is_err(), "{line}");
    }
}

#[test]
fn color_resolution_follows_the_choice() {
    assert!(resolve_color(ColorChoice::Always, false, true, true));
    assert!(!resolve_color(ColorChoice::Never, true, false, false));
    assert!(resolve_color(ColorChoice::Auto, true, false, false));
    assert!(!resolve_color(ColorChoice::Auto, false, false, false));
    assert!(!resolve_color(ColorChoice::Auto, true, true, false));
    assert!(!resolve_color(ColorChoice::Auto, true, false, true));
}

#[test]
fn auto_color_is_off_for_term_dumb_and_for_non_empty_no_color_on_a_tty() {
    use std::ffi::OsStr;
    let auto = |no_color: Option<&str>, dumb| {
        let no_color = no_color_requested(no_color.map(OsStr::new));
        resolve_color(ColorChoice::Auto, true, no_color, dumb)
    };
    assert!(!auto(None, true), "TERM=dumb");
    assert!(auto(Some(""), false), "NO_COLOR empty");
    assert!(!auto(Some("1"), false), "NO_COLOR=1");
    assert!(auto(None, false));
}

#[test]
fn the_mode_help_states_that_shell_always_needs_approval() {
    let cmd = Cli::command();
    let mode = cmd.get_arguments().find(|a| a.get_id() == "mode").unwrap();
    let help = mode.get_help().unwrap().to_string();
    assert!(
        help.contains("shell") && help.contains("approval"),
        "--mode help must state the shell approval boundary: {help}"
    );
}
