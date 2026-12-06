//! Config end to end: precedence, fail-fast on bad config, no leaks, no writes.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

struct Sandbox(PathBuf);

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn count_entries(dir: &Path) -> usize {
    fs::read_dir(dir)
        .expect("readable")
        .map(|e| {
            let p = e.expect("entry").path();
            1 + if p.is_dir() { count_entries(&p) } else { 0 }
        })
        .sum()
}

/// Runs `athena` in a fresh sandbox. With `seed`, writes `<ATHENA_HOME>/config.toml` first; afterwards
/// the sandbox must hold exactly that file (and its directory) and nothing else.
fn run(label: &str, args: &[&str], vars: &[(&str, &str)], seed: Option<&[u8]>) -> Output {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root =
        std::env::temp_dir().join(format!("athena-cfg-{}-{nanos}-{label}", std::process::id()));
    fs::create_dir_all(&root).unwrap();
    let sandbox = Sandbox(root);
    let home = sandbox.0.join("home");
    if let Some(bytes) = seed {
        fs::create_dir_all(&home).unwrap();
        fs::write(home.join("config.toml"), bytes).unwrap();
    }
    let out = Command::new(env!("CARGO_BIN_EXE_athena"))
        .args(args)
        .current_dir(&sandbox.0)
        .env("HOME", &home)
        .env("USERPROFILE", &home)
        .env("ATHENA_HOME", &home)
        .env_remove("ATHENA_MODEL")
        .env_remove("ATHENA_MODE")
        .env_remove("ATHENA_MAX_TURNS")
        .env_remove("ATHENA_TIMEOUT_SECS")
        .envs(vars.iter().copied())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("athena runs");
    let expected = if seed.is_some() { 2 } else { 0 };
    assert_eq!(
        count_entries(&sandbox.0),
        expected,
        "{label}: wrote to disk"
    );
    out
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

#[test]
fn doctor_in_an_empty_sandbox_reports_defaults_and_writes_nothing() {
    let out = run("doctor-empty", &["doctor"], &[], None);
    let stdout = text(&out.stdout);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    for line in [
        "model: unset",
        "mode: manual",
        "max_turns: 25",
        "timeout_secs: 60",
        "default (file not found)",
        "providers: 0",
    ] {
        assert!(stdout.contains(line), "missing `{line}` in:\n{stdout}");
    }
}

#[test]
fn corrupt_config_fails_exec_fast_without_leaking() {
    let out = run(
        "corrupt-exec",
        &["exec", "hi"],
        &[],
        Some(b"TOPSECRET_KEY = = ="),
    );
    let (stdout, stderr) = (text(&out.stdout), text(&out.stderr));
    assert_eq!(out.status.code(), Some(2), "{stderr}");
    assert!(stderr.contains("config.toml"), "{stderr}");
    assert!(!stdout.contains("TOPSECRET_KEY") && !stderr.contains("TOPSECRET_KEY"));
}

#[test]
fn corrupt_config_makes_doctor_exit_2_without_leaking() {
    // `run` also asserts the sandbox holds only the seeded config.toml and its directory.
    let out = run(
        "corrupt-doctor",
        &["doctor"],
        &[],
        Some(b"TOPSECRET_KEY = \"x\""),
    );
    let (stdout, stderr) = (text(&out.stdout), text(&out.stderr));
    assert_eq!(out.status.code(), Some(2), "{stderr}");
    assert!(
        stdout.contains("config_status: error:") || stderr.contains("config_status: error:"),
        "{stdout}\n{stderr}"
    );
    assert!(!stdout.contains("model:"), "fake config printed: {stdout}");
    assert!(!stdout.contains("TOPSECRET_KEY") && !stderr.contains("TOPSECRET_KEY"));
}

#[test]
fn bad_env_fails_exec_with_exit_2() {
    let out = run(
        "bad-env",
        &["exec", "hi"],
        &[("ATHENA_MAX_TURNS", "0")],
        None,
    );
    assert_eq!(out.status.code(), Some(2), "{}", text(&out.stderr));
}

#[test]
fn precedence_cli_then_env_then_file() {
    let file: &[u8] = b"mode = \"plan\"";
    let env = [("ATHENA_MODE", "auto")];
    let cli = run(
        "prec-cli",
        &["--mode", "manual", "doctor"],
        &env,
        Some(file),
    );
    assert!(
        text(&cli.stdout).contains("mode: manual"),
        "{}",
        text(&cli.stdout)
    );
    let from_env = run("prec-env", &["doctor"], &env, Some(file));
    assert!(text(&from_env.stdout).contains("mode: auto"));
    let from_file = run("prec-file", &["doctor"], &[], Some(file));
    assert!(text(&from_file.stdout).contains("mode: plan"));
}

#[test]
fn invalid_utf8_config_fails_doctor_and_exec_without_leaking() {
    let bytes = [
        0xff, 0xfe, b'T', b'O', b'P', b'S', b'E', b'C', b'R', b'E', b'T',
    ];
    let doctor = run("utf8-doctor", &["doctor"], &[], Some(&bytes));
    let exec = run("utf8-exec", &["exec", "hi"], &[], Some(&bytes));
    assert_eq!(doctor.status.code(), Some(2));
    assert!(text(&doctor.stdout).contains("config_status: error:"));
    assert_eq!(exec.status.code(), Some(2));
    assert!(text(&exec.stderr).contains("config.toml"));
    for out in [&doctor, &exec] {
        assert!(!text(&out.stdout).contains("TOPSECRET"));
        assert!(!text(&out.stderr).contains("TOPSECRET"));
    }
}

#[test]
fn doctor_warns_about_a_web_page_base_url_but_still_exits_0() {
    let cfg = b"[providers.nvidia]\nbase_url = \"https://build.nvidia.com/settings/api-keys\"\n\n[providers.ok]\nbase_url = \"https://api.example.com/v1\"\n";
    let out = run("doctor-web", &["doctor"], &[], Some(cfg));
    let stdout = text(&out.stdout);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let warn = "warning: providers.nvidia.base_url looks like a web page; run /connect to fix it";
    assert!(stdout.contains(warn), "{stdout}");
    assert!(!stdout.contains("providers.ok.base_url"), "{stdout}");
}

#[test]
fn doctor_prints_config_file_with_one_separator_style() {
    let base = std::env::temp_dir().join("athena-d4-missing");
    let slashed = base.to_string_lossy().replace('\\', "/");
    let out = run(
        "doctor-sep",
        &["doctor"],
        &[("ATHENA_HOME", &slashed)],
        None,
    );
    let expected = format!("config_file: {}", base.join("config.toml").display());
    let stdout = text(&out.stdout);
    assert!(
        stdout.lines().any(|l| l == expected),
        "want `{expected}` in:\n{stdout}"
    );
}
