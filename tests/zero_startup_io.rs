//! Startup must touch nothing: no files, no directories, no keyring, no network.
//! Every run gets a fresh, empty sandbox whose HOME-like paths do not exist; the
//! sandbox must still be empty after the process exits.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

/// A unique empty directory under the system temp dir, removed on drop.
struct Sandbox {
    root: PathBuf,
}

impl Sandbox {
    fn new(label: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock is after 1970")
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "athena-step1-{}-{nanos}-{label}",
            std::process::id()
        ));
        fs::create_dir_all(&root).expect("create sandbox");
        Self { root }
    }

    /// A path inside the sandbox that is deliberately never created.
    fn home(&self) -> PathBuf {
        self.root.join("home")
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

/// Number of files and directories below `dir`, recursively.
fn count_entries(dir: &Path) -> usize {
    fs::read_dir(dir)
        .expect("sandbox is readable")
        .map(|entry| {
            let path = entry.expect("directory entry").path();
            1 + if path.is_dir() {
                count_entries(&path)
            } else {
                0
            }
        })
        .sum()
}

/// Runs `athena` with piped (non-terminal) stdio and asserts the sandbox is still empty.
fn run(label: &str, args: &[&str]) -> Output {
    let sandbox = Sandbox::new(label);
    let home = sandbox.home();
    let out = Command::new(env!("CARGO_BIN_EXE_athena"))
        .args(args)
        .current_dir(&sandbox.root)
        .env("HOME", &home)
        .env("USERPROFILE", &home)
        .env("ATHENA_HOME", &home)
        .env("APPDATA", home.join("appdata"))
        .env("LOCALAPPDATA", home.join("localappdata"))
        .env("XDG_CONFIG_HOME", home.join("config"))
        .env("XDG_DATA_HOME", home.join("data"))
        .env("XDG_CACHE_HOME", home.join("cache"))
        .env("XDG_STATE_HOME", home.join("state"))
        .env("TEMP", home.join("temp"))
        .env("TMP", home.join("temp"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("athena runs");
    assert_eq!(
        count_entries(&sandbox.root),
        0,
        "{label}: startup wrote to disk"
    );
    out
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

#[test]
fn help_exits_0() {
    let out = run("help", &["--help"]);
    assert_eq!(out.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&out.stdout).contains("exec"));
}

#[test]
fn version_exits_0() {
    let out = run("version", &["--version"]);
    assert_eq!(out.status.code(), Some(0));
}

#[test]
fn unknown_flag_exits_2() {
    let out = run("unknown-flag", &["--unknown-flag"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
}

#[test]
fn invalid_model_exits_2_even_with_help() {
    let out = run("model-help", &["--model", "invalidformat", "--help"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
}

#[test]
fn invalid_model_before_a_subcommand_exits_2() {
    let out = run("model-exec", &["--model", "bad", "exec", "hi"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
}

#[test]
fn malformed_resume_ids_exit_2_with_a_message() {
    for (label, arg) in [
        ("resume-path", "--resume=../../secret"),
        ("resume-empty", "--resume="),
    ] {
        let out = run(label, &[arg, "doctor"]);
        assert_eq!(out.status.code(), Some(2), "{arg}");
        assert!(out.stdout.is_empty(), "{arg}");
        assert!(!stderr(&out).is_empty(), "{arg}");
    }
}

#[test]
fn malformed_session_ids_exit_2_with_a_message() {
    for (label, args) in [
        ("delete-path", ["sessions", "delete", "../../secret"]),
        ("export-path", ["sessions", "export", "../secret"]),
    ] {
        let out = run(label, &args);
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        assert!(out.stdout.is_empty(), "{args:?}");
        assert!(!stderr(&out).is_empty(), "{args:?}");
    }
}

#[test]
fn interactive_without_a_terminal_exits_2_and_points_at_exec() {
    let out = run("interactive", &[]);
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    assert!(
        stderr(&out).contains("athena exec"),
        "stderr: {}",
        stderr(&out)
    );
}
