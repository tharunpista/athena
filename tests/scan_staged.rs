//! `athena scan-staged` exit codes against throwaway git repos.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn git(dir: &Path, args: &[&str]) -> bool {
    Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .output()
        .is_ok_and(|o| o.status.success())
}

fn repo(label: &str) -> Option<PathBuf> {
    let dir =
        std::env::temp_dir().join(format!("athena-scanstaged-{}-{label}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    git(&dir, &["init", "-q"]).then_some(dir)
}

fn scan(dir: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_athena"))
        .arg("scan-staged")
        .current_dir(dir)
        .output()
        .expect("athena runs")
}

#[test]
fn clean_stage_prints_clean_and_exits_zero() {
    let Some(dir) = repo("clean") else { return };
    fs::write(dir.join("a.txt"), "just text\n").unwrap();
    assert!(git(&dir, &["add", "a.txt"]));
    let out = scan(&dir);
    let _ = fs::remove_dir_all(&dir);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "clean");
}

#[test]
fn staged_secret_exits_one_without_echoing_it() {
    let Some(dir) = repo("secret") else { return };
    fs::write(dir.join("c.txt"), "token = sk-test-0001-abcdef\n").unwrap();
    assert!(git(&dir, &["add", "c.txt"]));
    let out = scan(&dir);
    let _ = fs::remove_dir_all(&dir);
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.status.code(), Some(1), "{text}");
    assert!(text.contains("possible secrets"), "{text}");
    assert!(!text.contains("test-0001"), "{text}");
}

#[test]
fn staged_aws_keys_exit_one_without_echoing_them() {
    for (label, line) in [
        ("awsid", "aws_access_key_id = AKIA0123456789ABCDEF\n"),
        (
            "awssecret",
            "aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n",
        ),
    ] {
        let Some(dir) = repo(label) else { return };
        fs::write(dir.join("c.txt"), line).unwrap();
        assert!(git(&dir, &["add", "c.txt"]));
        let out = scan(&dir);
        let _ = fs::remove_dir_all(&dir);
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(out.status.code(), Some(1), "{label}: {text}");
        assert!(
            !text.contains("0123456789ABCDEF") && !text.contains("EXAMPLEKEY"),
            "{text}"
        );
    }
}
