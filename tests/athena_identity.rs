//! The binary identifies itself as `athena`, and bare `athena` opens the agent session.

use std::process::{Command, Stdio};

fn athena() -> Command {
    Command::new(env!("CARGO_BIN_EXE_athena"))
}

#[test]
fn version_prints_exactly_athena_0_1_0() {
    let out = athena().arg("--version").output().unwrap();
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim_end(),
        "athena 0.1.0"
    );
}

#[test]
fn bare_athena_without_a_tty_takes_the_interactive_path_not_usage() {
    let home = std::env::temp_dir().join(format!("athena-identity-{}", std::process::id()));
    std::fs::create_dir_all(&home).unwrap();
    let mut cmd = athena();
    cmd.current_dir(&home)
        .env("HOME", &home)
        .env("USERPROFILE", &home)
        .env("ATHENA_HOME", &home)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (name, _) in std::env::vars() {
        if name.starts_with("ATHENA_") && name != "ATHENA_HOME" || is_provider_var(&name) {
            cmd.env_remove(name);
        }
    }
    let out = cmd.output().unwrap();
    let _ = std::fs::remove_dir_all(&home);

    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    // Without a TTY, bare `athena` routes to the interactive path and refuses with exit 2
    // (existing behaviour, also pinned by tests/interactive.rs). It is not clap usage/help.
    assert_eq!(out.status.code(), Some(2), "stderr: {stderr}");
    assert!(
        stderr.contains("interactive mode needs a terminal"),
        "stderr: {stderr}"
    );
    assert!(!stdout.contains("Usage:") && !stderr.contains("Usage:"));
}

fn is_provider_var(name: &str) -> bool {
    [
        "OPENAI",
        "ANTHROPIC",
        "OPENROUTER",
        "NVIDIA",
        "OLLAMA",
        "GEMINI",
        "GROQ",
        "MISTRAL",
    ]
    .iter()
    .any(|p| name.starts_with(p))
}
