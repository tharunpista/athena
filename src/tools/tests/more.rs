//! Tests for the approval prompt, env scrub, read/write hardening and shell kill.

use super::*;

fn manual_prompt(command: &str, answer: &str) -> (String, String) {
    // Unique per call: these tests run in parallel.
    static CALLS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let call = CALLS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let root = workspace(&format!("approval-{call}"));
    let (out, prompt) = run_with(
        &root,
        WorkMode::Manual,
        true,
        answer,
        "shell",
        json!({"command": command}),
    );
    let _ = fs::remove_dir_all(&root);
    (out.unwrap(), prompt)
}

#[test]
fn approval_shows_a_command_hidden_after_many_spaces() {
    let command = format!("echo hi{}; evil_second_command", " ".repeat(200));
    let (out, prompt) = manual_prompt(&command, "n\n");
    assert!(prompt.contains("evil_second_command"), "{prompt}");
    assert!(out.contains("denied"), "{out}");
}

#[test]
fn approval_lists_every_line_and_states_the_count() {
    let (_, prompt) = manual_prompt("echo one\necho two\nevil_third", "n\n");
    assert!(prompt.contains("3 lines"), "{prompt}");
    assert!(
        prompt.contains("evil_third") && prompt.contains("echo two"),
        "{prompt}"
    );
}

#[test]
fn approval_renders_control_characters_visibly() {
    let (_, prompt) = manual_prompt("echo \u{1b}[2J\rhidden", "n\n");
    // The only raw escape is the prompt's own leading colour reset.
    let prompt = prompt.strip_prefix("\x1b[0m\n").expect("reset").to_owned();
    assert!(
        !prompt.contains('\u{1b}') && !prompt.contains('\r'),
        "{prompt:?}"
    );
    assert!(
        prompt.contains("\\x1b") && prompt.contains("\\x0d"),
        "{prompt}"
    );
}

#[test]
fn approval_of_a_very_long_command_is_refused_and_says_what_is_hidden() {
    let command = format!("echo {}", "a".repeat(2500));
    let (out, prompt) = manual_prompt(&command, "y\n");
    assert!(prompt.contains("505 characters hidden"), "{prompt}");
    assert!(
        out.contains("denied"),
        "answering y must not approve hidden text: {out}"
    );
}

#[test]
fn unlisted_names_matching_any_credential_pattern_are_withheld() {
    for name in [
        "AWS_ACCESS_KEY_ID",
        "MYAPIKEY",
        "DB_PASSWD",
        "GPG_PASSPHRASE",
        "ROOT_PASS",
        "GITHUB_PAT",
        "DEPLOY_PAT",
        "DATABASE_URL",
        "SENTRY_DSN",
        "SSH_PRIVATE_KEY_FILE",
        "GOOGLE_CREDENTIALS",
        "AWS_SESSION_TOKEN",
        "token",
        "PASSWORD",
        "SECRET",
        "KEY",
        "API_KEY",
        "auth",
    ] {
        assert!(!is_allowed_name(name), "{name} must be withheld");
    }
    for name in [
        "PATH",
        "HOME",
        "USERPROFILE",
        "TEMP",
        "TMP",
        "SYSTEMROOT",
        "LANG",
        "TERM",
        "PATHEXT",
    ] {
        assert!(is_allowed_name(name), "{name} must survive");
    }
}

#[test]
fn read_refuses_directories_and_oversized_files_but_reads_small_ones() {
    let root = workspace("readguard");
    fs::create_dir(root.join("d")).unwrap();
    fs::write(root.join("small.txt"), "hi").unwrap();
    fs::write(root.join("big.txt"), vec![b'a'; READ_CAP + 1]).unwrap();
    assert!(read_text(&root.join("d")).is_err());
    assert!(read_text(&root.join("big.txt"))
        .unwrap_err()
        .contains("too large"));
    assert_eq!(read_text(&root.join("small.txt")).unwrap(), "hi");
    // Exactly at the cap still reads.
    fs::write(root.join("edge.txt"), vec![b'a'; READ_CAP]).unwrap();
    assert_eq!(read_text(&root.join("edge.txt")).unwrap().len(), READ_CAP);
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn a_failing_rename_leaves_the_original_file_and_no_temp_file() {
    let root = workspace("atomic");
    let file = root.join("a.txt");
    fs::write(&file, "original").unwrap();
    let failing = |_: &Path, _: &Path| Err(std::io::Error::other("boom"));
    assert!(write_atomic_with(&file, "new", failing).is_err());
    assert_eq!(fs::read_to_string(&file).unwrap(), "original");
    assert_eq!(
        fs::read_dir(&root).unwrap().count(),
        1,
        "temp file left behind"
    );
    write_atomic_with(&file, "new", |a, b| fs::rename(a, b)).unwrap();
    assert_eq!(fs::read_to_string(&file).unwrap(), "new");
    let _ = fs::remove_dir_all(&root);
}

/// The name `write_atomic` used before temp names were random.
fn old_predictable_temp(root: &Path, name: &str) -> PathBuf {
    root.join(format!(".{name}.athena-tmp-{}", std::process::id()))
}

#[test]
fn a_file_planted_at_the_old_predictable_temp_name_is_not_overwritten() {
    let root = workspace("plant-file");
    let file = root.join("a.txt");
    let planted = old_predictable_temp(&root, "a.txt");
    fs::write(&planted, "planted").unwrap();
    write_atomic(&file, "new").unwrap();
    assert_eq!(fs::read_to_string(&file).unwrap(), "new");
    assert_eq!(fs::read_to_string(&planted).unwrap(), "planted");
    let _ = fs::remove_dir_all(&root);
}

#[cfg(unix)]
#[test]
fn a_symlink_planted_at_the_old_temp_name_is_not_followed() {
    let root = workspace("plant-link");
    let victim = root.join("victim.txt");
    fs::write(&victim, "victim").unwrap();
    let planted = old_predictable_temp(&root, "a.txt");
    std::os::unix::fs::symlink(&victim, &planted).unwrap();
    write_atomic(&root.join("a.txt"), "new").unwrap();
    assert_eq!(fs::read_to_string(&victim).unwrap(), "victim");
    assert_eq!(fs::read_to_string(root.join("a.txt")).unwrap(), "new");
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn successive_temp_files_have_different_names() {
    let root = workspace("temp-names");
    let seen = std::cell::RefCell::new(Vec::new());
    let record = |from: &Path, _: &Path| {
        seen.borrow_mut().push(from.to_path_buf());
        Err(std::io::Error::other("stop"))
    };
    let file = root.join("a.txt");
    let _ = write_atomic_with(&file, "x", record);
    let _ = write_atomic_with(&file, "x", record);
    let names = seen.borrow();
    assert_eq!(names.len(), 2);
    assert_ne!(names[0], names[1]);
    assert_ne!(names[0], old_predictable_temp(&root, "a.txt"));
    let _ = fs::remove_dir_all(&root);
}

fn run_shell(root: &Path, command: &str, timeout: Duration) -> Result<String, String> {
    shell(
        root,
        &[],
        &json!({"command": command}),
        timeout,
        &CancelFlag::new(),
    )
}

#[cfg(windows)]
#[test]
fn shell_timeout_kills_grandchildren_too() {
    let root = workspace("tree");
    let started = Instant::now();
    let out = run_shell(
        &root,
        "ping -n 30 127.0.0.1 > hold.txt",
        Duration::from_secs(1),
    );
    assert!(out.unwrap_err().contains("timed out"));
    assert!(started.elapsed() < Duration::from_secs(5));
    // The surviving ping would keep hold.txt open, and Windows refuses to delete an open file.
    let deleted = (0..20).any(|_| {
        fs::remove_file(root.join("hold.txt")).is_ok() || {
            std::thread::sleep(Duration::from_millis(100));
            false
        }
    });
    assert!(deleted, "grandchild still running after timeout");
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn a_grandchild_holding_the_pipe_yields_partial_output_that_says_so() {
    let root = workspace("partial");
    let command = if cfg!(windows) {
        "start /b ping -n 6 127.0.0.1 >nul & echo hello"
    } else {
        "sleep 6 & echo hello"
    };
    let out = run_shell(&root, command, Duration::from_secs(20)).unwrap();
    assert!(out.contains("hello"), "{out}");
    assert!(out.contains("partial"), "{out}");
    let _ = fs::remove_dir_all(&root);
}
