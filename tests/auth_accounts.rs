//! `athena auth` account lifecycle across separate processes on one ATHENA_HOME.

use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

const K1: &str = "sk-test-PLANTED-0001";
const K2: &str = "sk-test-PLANTED-0002";

struct Sandbox(PathBuf);

impl Sandbox {
    fn new() -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        // Two tests can start within one clock tick, so the time alone is not unique.
        static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let root =
            std::env::temp_dir().join(format!("athena-acct-{}-{nanos}-{n}", std::process::id()));
        fs::create_dir_all(&root).unwrap();
        Self(root)
    }

    fn run(&self, args: &[&str], stdin: &str) -> (bool, String) {
        let mut child = Command::new(env!("CARGO_BIN_EXE_athena"))
            .args(args)
            .current_dir(&self.0)
            .env("HOME", &self.0)
            .env("USERPROFILE", &self.0)
            .env("ATHENA_HOME", &self.0)
            .env("ATHENA_VAULT_PASSPHRASE", "pass-test-0001")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(stdin.as_bytes())
            .unwrap();
        let out: Output = child.wait_with_output().unwrap();
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        (out.status.success(), text)
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn accounts_register_rotate_revoke_and_delete_across_processes() {
    let sb = Sandbox::new();
    let (ok, text) = sb.run(&["auth", "register", "openai", "work"], &format!("{K1}\n"));
    assert!(ok && text.contains("registered openai/work fp-"), "{text}");
    let fp1 = text.trim().rsplit(' ').next().unwrap().to_owned();
    assert_eq!(fp1.len(), 27, "{text}");

    let (ok, text) = sb.run(&["auth", "register", "openai", "other"], &format!("{K1}\n"));
    assert!(
        !ok && text.contains(&fp1) && text.contains("work"),
        "{text}"
    );
    assert!(!text.contains(K1));

    let (_, listed) = sb.run(&["auth", "accounts", "openai"], "");
    assert!(
        listed.contains(&fp1) && listed.contains("Unverified"),
        "{listed}"
    );

    let (ok, text) = sb.run(&["auth", "rotate", "openai", "work"], &format!("{K2}\n"));
    assert!(ok && !text.contains(&fp1) && !text.contains(K2), "{text}");
    let (ok, text) = sb.run(&["auth", "revoke", "openai", "work"], "");
    assert!(ok, "{text}");
    let (_, listed) = sb.run(&["auth", "accounts", "openai"], "");
    assert!(
        listed.contains("Revoked") && !listed.contains(&fp1),
        "{listed}"
    );

    let (ok, text) = sb.run(&["auth", "register", "openai", "bad"], "two words\n");
    assert!(!ok && !text.contains("two words"), "{text}");
    let (ok, text) = sb.run(&["auth", "remove", "openai", "work"], "");
    assert!(ok, "{text}");
    let (_, listed) = sb.run(&["auth", "accounts", "openai"], "");
    assert!(listed.trim().is_empty(), "{listed}");
    let vault = fs::read(sb.0.join("credentials.vault")).unwrap();
    assert!(!String::from_utf8_lossy(&vault).contains("sk-test"));
}

#[test]
fn status_lists_other_providers_when_one_is_revoked() {
    let sb = Sandbox::new();
    let (ok, text) = sb.run(
        &["auth", "register", "openai", "default"],
        &format!("{K1}\n"),
    );
    assert!(ok, "{text}");
    let (ok, text) = sb.run(&["auth", "revoke", "openai", "default"], "");
    assert!(ok, "{text}");
    let (ok, text) = sb.run(&["auth", "status"], "");
    assert!(ok, "{text}");
    assert!(
        text.contains("openai: unavailable (credential is revoked)"),
        "{text}"
    );
    assert!(text.lines().count() > 1, "{text}");
}

#[test]
fn login_rejects_a_key_with_whitespace_and_reports_a_replaced_revoked_key() {
    let sb = Sandbox::new();
    let (ok, text) = sb.run(&["auth", "login", "openai"], "two words\n");
    assert!(!ok && !text.contains("words"), "{text}");
    let (ok, text) = sb.run(
        &["auth", "register", "openai", "default"],
        &format!("{K1}\n"),
    );
    assert!(ok, "{text}");
    sb.run(&["auth", "revoke", "openai", "default"], "");
    let (ok, text) = sb.run(&["auth", "login", "openai"], &format!("{K2}\n"));
    assert!(ok && text.contains("replaced a revoked key"), "{text}");
    assert!(!text.contains(K2));
}
