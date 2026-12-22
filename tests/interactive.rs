//! `athena` with no subcommand and no terminal. A real-terminal test of the interactive loop needs a
//! PTY crate, which is out of scope here; the unit tests in src/cmd/interactive/tests.rs drive
//! the loop itself with scripted input.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

struct Sandbox {
    root: PathBuf,
}

impl Sandbox {
    fn new(config: Option<&str>) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        // Two tests can start within one clock tick, so the time alone is not unique.
        static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let root =
            std::env::temp_dir().join(format!("athena-int-{}-{nanos}-{n}", std::process::id()));
        fs::create_dir_all(root.join("home")).unwrap();
        fs::create_dir_all(root.join("ws")).unwrap();
        if let Some(text) = config {
            fs::write(root.join("home").join("config.toml"), text).unwrap();
        }
        Self { root }
    }

    fn run_piped(&self) -> Output {
        let home = self.root.join("home");
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_athena"));
        cmd.current_dir(self.root.join("ws"))
            .env("HOME", &home)
            .env("USERPROFILE", &home)
            .env("ATHENA_HOME", &home)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for var in [
            "ATHENA_API_KEY",
            "ATHENA_MODEL",
            "ATHENA_MODE",
            "ATHENA_MAX_TURNS",
        ] {
            cmd.env_remove(var);
        }
        cmd.spawn().unwrap().wait_with_output().unwrap()
    }

    /// Only the files the test itself created may exist.
    fn assert_only(&self, created: &[&str]) {
        let mut found = Vec::new();
        collect(&self.root, &self.root, &mut found);
        found.sort();
        let mut want: Vec<String> = created.iter().map(|f| (*f).to_owned()).collect();
        want.sort();
        assert_eq!(found, want);
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn collect(base: &Path, dir: &Path, out: &mut Vec<String>) {
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            collect(base, &path, out);
        } else {
            let rel = path.strip_prefix(base).unwrap();
            out.push(
                rel.to_string_lossy()
                    .replace(std::path::MAIN_SEPARATOR, "/"),
            );
        }
    }
}

fn assert_guidance(out: &Output) {
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    assert!(String::from_utf8_lossy(&out.stderr).contains("athena exec"));
}

#[test]
fn piped_stdin_without_a_subcommand_points_at_exec() {
    let sandbox = Sandbox::new(None);
    assert_guidance(&sandbox.run_piped());
    sandbox.assert_only(&[]);
}

#[test]
fn piped_stdin_with_no_model_configured_still_uses_the_guidance_path() {
    let sandbox = Sandbox::new(Some(
        "[providers.ollama]\nbase_url = \"http://127.0.0.1:1/v1\"\n",
    ));
    assert_guidance(&sandbox.run_piped());
    sandbox.assert_only(&["home/config.toml"]);
}
