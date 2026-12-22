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

/// `athena` with `home` as its home and no Athena or provider-key variables but `vars`.
fn athena(cwd: &Path, home: &Path, args: &[&str], vars: &[(&str, &str)]) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_athena"));
    for (name, _) in std::env::vars_os() {
        let text = name.to_string_lossy();
        if text.starts_with("ATHENA_") || text.ends_with("_API_KEY") {
            cmd.env_remove(&name);
        }
    }
    cmd.args(args)
        .current_dir(cwd)
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env("ATHENA_HOME", home)
        .envs(vars.iter().copied())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("athena runs")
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
    let out = athena(&sandbox.0, &home, args, vars);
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

/// The `next:` lines of a doctor run that must exit 0.
fn next_steps(out: &Output) -> Vec<String> {
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    text(&out.stdout)
        .lines()
        .filter_map(|l| l.strip_prefix("next: ").map(str::to_owned))
        .collect()
}

#[test]
fn doctor_on_a_fresh_install_says_how_to_add_a_key_and_a_model() {
    let out = run("next-fresh", &["doctor"], &[], None);
    let steps = next_steps(&out);
    assert_eq!(steps.len(), 2, "{steps:?}");
    assert!(steps[0].contains("no provider key") && steps[0].contains("/connect"));
    assert!(steps[0].contains("--from-env"), "{steps:?}");
    assert!(steps[1].contains("no model") && steps[1].contains("/models"));
    assert!(steps[1].contains("config.toml"), "{steps:?}");
    // The report itself is unchanged: the steps come after its last line.
    let stdout = text(&out.stdout);
    assert!(stdout.find("color: ").unwrap() < stdout.find("next: ").unwrap());
}

#[test]
fn doctor_names_the_missing_key_of_the_chosen_model() {
    let model = ["-m", "mistral/m", "doctor"];
    let steps = next_steps(&run("next-key", &model, &[], None));
    assert_eq!(steps.len(), 1, "{steps:?}");
    assert!(steps[0].contains("`mistral`") && steps[0].contains("MISTRAL_API_KEY"));
    // Another provider's key does not help this model.
    let other = [("OPENAI_API_KEY", "sk-fake-0001")];
    assert_eq!(
        next_steps(&run("next-other", &model, &other, None)).len(),
        1
    );
}

#[test]
fn doctor_has_no_next_step_when_nothing_is_missing_and_never_prints_the_key() {
    for (label, model, vars) in [
        (
            "own",
            "mistral/m",
            vec![("MISTRAL_API_KEY", "sk-fake-0001")],
        ),
        (
            "generic",
            "mistral/m",
            vec![("ATHENA_API_KEY", "sk-fake-0001")],
        ),
        ("local", "ollama/m", vec![]),
    ] {
        let out = run(label, &["-m", model, "doctor"], &vars, None);
        assert!(
            next_steps(&out).is_empty(),
            "{label}: {}",
            text(&out.stdout)
        );
        assert!(!text(&out.stdout).contains("sk-fake-0001"), "{label}");
    }
}

#[test]
fn doctor_with_a_key_but_no_model_asks_only_for_the_model() {
    let key = [("MISTRAL_API_KEY", "sk-fake-0001")];
    let steps = next_steps(&run("next-model", &["doctor"], &key, None));
    assert_eq!(steps.len(), 1, "{steps:?}");
    assert!(steps[0].contains("no model"), "{steps:?}");
}

#[test]
fn doctor_explains_a_provider_without_a_base_url() {
    for provider in ["nosuch", "cloudflare"] {
        let model = format!("{provider}/m");
        let steps = next_steps(&run(provider, &["-m", &model, "doctor"], &[], None));
        assert_eq!(steps.len(), 1, "{steps:?}");
        let field = format!("providers.{provider}.base_url");
        assert!(steps[0].contains(&field), "{steps:?}");
    }
}

#[test]
fn doctor_says_what_to_do_about_a_bad_setting() {
    let file = run("next-bad-file", &["doctor"], &[], Some(b"mode = 1"));
    let env = [("ATHENA_MAX_TURNS", "0")];
    let env = run("next-bad-env", &["doctor"], &env, None);
    for out in [file, env] {
        assert_eq!(out.status.code(), Some(2));
        let stdout = text(&out.stdout);
        assert!(stdout.contains("\nnext: correct the "), "{stdout}");
    }
}

/// Opening or migrating the store would fail on these bytes, take the lock or ask the keyring.
#[test]
fn doctor_never_opens_changes_or_prints_the_credential_store() {
    for (label, file) in [
        ("vault", "credentials.vault"),
        ("legacy", "credentials.json"),
    ] {
        let root = std::env::temp_dir().join(format!("athena-cfg-{}-{label}", std::process::id()));
        let sandbox = Sandbox(root);
        let home = sandbox.0.join("home");
        fs::create_dir_all(&home).unwrap();
        let bytes = r#"{"openai": "sk-fake-stored-0001"}"#;
        fs::write(home.join(file), bytes).unwrap();
        let out = athena(&sandbox.0, &home, &["-m", "openai/m", "doctor"], &[]);
        let steps = next_steps(&out);
        assert_eq!(steps.len(), 1, "{label}: {steps:?}");
        assert!(steps[0].contains("does not open"), "{label}: {steps:?}");
        assert!(steps[0].contains("athena models openai"), "{steps:?}");
        assert!(!text(&out.stdout).contains("sk-fake"), "{label}");
        assert_eq!(fs::read_to_string(home.join(file)).unwrap(), bytes);
        assert_eq!(count_entries(&sandbox.0), 2, "{label}: wrote to disk");
    }
}
