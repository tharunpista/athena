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

#[cfg(unix)]
#[test]
fn an_overwritten_file_keeps_its_permissions() {
    use std::os::unix::fs::PermissionsExt;
    let root = workspace("keep-mode");
    for mode in [0o755, 0o600, 0o444] {
        let file = root.join(format!("f{mode:o}"));
        fs::write(&file, "old").unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(mode)).unwrap();
        write_atomic(&file, "new").unwrap();
        assert_eq!(fs::read_to_string(&file).unwrap(), "new");
        let now = fs::metadata(&file).unwrap().permissions().mode() & 0o777;
        assert_eq!(now, mode, "{now:o} is not {mode:o}");
    }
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

fn put(root: &Path, rel: &str) {
    let path = root.join(rel);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, "x").unwrap();
}

#[test]
fn list_files_is_recursive_sorted_and_skips_build_and_vcs_directories() {
    let root = workspace("list");
    for rel in ["src/z.rs", "src/a/b.rs", "b.txt", "a.txt", ".env"] {
        put(&root, rel);
    }
    for rel in [
        ".git/config",
        "target/out",
        "node_modules/m.js",
        "src/target/t",
    ] {
        put(&root, rel);
    }
    let all = ".env\na.txt\nb.txt\nsrc/a/b.rs\nsrc/z.rs";
    assert_eq!(auto(&root, "list_files", json!({})), all);
    assert_eq!(auto(&root, "list_files", json!({"path": "."})), all);
    // A subdirectory still yields workspace-relative paths.
    let sub = auto(&root, "list_files", json!({"path": "src"}));
    assert_eq!(sub, "src/a/b.rs\nsrc/z.rs");
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn list_files_reports_empty_missing_file_and_outside_paths() {
    let root = workspace("list-errors");
    assert_eq!(auto(&root, "list_files", json!({})), "no files");
    fs::create_dir_all(root.join("hollow/inner")).unwrap();
    assert_eq!(auto(&root, "list_files", json!({})), "no files");
    put(&root, "f.txt");
    for path in ["f.txt", "nope", "../", "nope/../.."] {
        let out = auto(&root, "list_files", json!({"path": path}));
        assert!(out.starts_with("error:"), "{path}: {out}");
    }
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn list_files_stops_at_the_cap_and_says_so() {
    let root = workspace("list-cap");
    for n in 0..MAX_LIST_ENTRIES {
        put(&root, &format!("f{n:04}"));
    }
    // An empty directory left after the last file must not count as truncation.
    fs::create_dir(root.join("zz")).unwrap();
    let out = auto(&root, "list_files", json!({}));
    assert_eq!(out.lines().count(), MAX_LIST_ENTRIES);
    assert!(!out.contains("truncated"), "{out}");
    put(&root, "zz/more");
    let out = auto(&root, "list_files", json!({}));
    assert_eq!(out.lines().count(), MAX_LIST_ENTRIES + 1);
    assert_eq!(out.lines().last(), Some("... truncated at 500 files"));
    assert!(!out.contains("zz/more"), "{out}");
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn list_files_escapes_control_characters_in_names() {
    assert_eq!(
        escape_controls("a\nb\r\u{1b}\u{2028}é"),
        "a\\nb\\r\\u{1b}\\u{2028}é"
    );
    // Windows rejects C0 characters in names but accepts U+0085, a line break too.
    let root = workspace("list-escape");
    put(&root, "a\u{85}b");
    assert_eq!(auto(&root, "list_files", json!({})), "a\\u{85}b");
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn list_files_skips_protected_directories_and_symlinks() {
    let (root, home) = protected_workspace("list-protected");
    let outside = workspace("list-link-target");
    put(&outside, "leak.txt");
    put(&root, "plain.txt");
    put(&home, "secret.txt");
    dir_link(&outside, &root.join("out"));
    let guard = [home];
    let run = |args: serde_json::Value| {
        let (mut reader, mut prompt) = (Cursor::new(Vec::new()), Vec::new());
        let mut ctx = ToolCtx {
            root: &root,
            mode: WorkMode::Auto,
            stdin_tty: false,
            reader: &mut reader,
            prompt: &mut prompt,
            shell_timeout: Duration::from_secs(20),
            cancel: &CancelFlag::new(),
            protected: &guard,
        };
        let call = ToolCall {
            id: "c".into(),
            name: "list_files".into(),
            arguments: args.to_string(),
        };
        execute(&mut ctx, &call).unwrap()
    };
    assert_eq!(run(json!({})), "plain.txt");
    assert!(run(json!({"path": "athena-home"})).starts_with("error:"));
    assert!(run(json!({"path": "out"})).starts_with("error:"));
    let _ = fs::remove_dir_all(&root);
    let _ = fs::remove_dir_all(&outside);
}

#[test]
fn list_files_never_prompts_or_reaches_shell_in_any_mode() {
    let root = workspace("list-noshell");
    put(&root, "a.txt");
    let args = json!({"path": ".", "command": "echo x > marker.txt"});
    for mode in [WorkMode::Manual, WorkMode::Auto, WorkMode::Plan] {
        for tty in [true, false] {
            let (out, prompt) = run_with(&root, mode, tty, "y\n", "list_files", args.clone());
            assert_eq!(out.unwrap(), "a.txt");
            assert!(prompt.is_empty(), "{prompt}");
        }
    }
    assert!(!root.join("marker.txt").exists());
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn list_files_accepts_blank_arguments_and_is_advertised() {
    let root = workspace("list-blank");
    let (mut reader, mut prompt) = (Cursor::new(Vec::new()), Vec::new());
    let mut ctx = ToolCtx {
        root: &root,
        mode: WorkMode::Plan,
        stdin_tty: false,
        reader: &mut reader,
        prompt: &mut prompt,
        shell_timeout: Duration::from_secs(20),
        cancel: &CancelFlag::new(),
        protected: &[],
    };
    let call = ToolCall {
        id: "c".into(),
        name: "list_files".into(),
        arguments: String::new(),
    };
    assert_eq!(execute(&mut ctx, &call).unwrap(), "no files");
    let schemas = schemas();
    let tool = schemas
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["function"]["name"] == "list_files")
        .unwrap();
    assert_eq!(tool["function"]["parameters"]["required"], json!([]));
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn secret_looking_path_names_are_withheld_from_list_files_and_grep() {
    let root = workspace("list-withheld");
    let long = "packages/web-client/src/components/OAuth2/SignInWithGoogleButton";
    assert!(!crate::scanner::scan(long).is_empty(), "fixture must trip");
    fs::create_dir_all(root.join(long).parent().unwrap()).unwrap();
    fs::write(root.join(long), "one\nneedle").unwrap();
    fs::write(root.join("plain.txt"), "needle").unwrap();
    let listed = auto(&root, "list_files", json!({}));
    assert_eq!(listed, "[name withheld]\nplain.txt");
    let found = auto(&root, "grep", json!({"pattern": "needle"}));
    assert_eq!(found, "[name withheld]:2:needle\nplain.txt:1:needle");
    for out in [listed, found] {
        assert!(crate::scanner::check_outbound(&json!([out])).is_ok());
    }
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn a_cancelled_run_stops_the_list_files_and_grep_walks() {
    let root = workspace("walk-cancel");
    fs::write(root.join("a.txt"), "needle").unwrap();
    let cancel = CancelFlag::new();
    cancel.cancel();
    for (name, args) in [
        ("list_files", json!({})),
        ("grep", json!({"pattern": "needle"})),
    ] {
        let (mut reader, mut prompt) = (Cursor::new(Vec::new()), Vec::new());
        let mut ctx = ToolCtx {
            root: &root,
            mode: WorkMode::Auto,
            stdin_tty: false,
            reader: &mut reader,
            prompt: &mut prompt,
            shell_timeout: Duration::from_secs(20),
            cancel: &cancel,
            protected: &[],
        };
        let call = ToolCall {
            id: "c".into(),
            name: name.into(),
            arguments: args.to_string(),
        };
        assert_eq!(execute(&mut ctx, &call).unwrap(), "error: cancelled");
    }
    let _ = fs::remove_dir_all(&root);
}

/// A junction on Windows, which unlike a symlink needs no privilege.
fn dir_link(target: &Path, at: &Path) {
    #[cfg(windows)]
    {
        // `mklink` does not understand the `\\?\` prefix of canonical paths.
        let plain = |p: &Path| p.to_str().unwrap().trim_start_matches(r"\\?\").to_owned();
        let status = Command::new("cmd")
            .args(["/C", "mklink", "/J", &plain(at), &plain(target)])
            .stdout(Stdio::null())
            .status()
            .unwrap();
        assert!(status.success(), "mklink /J failed");
    }
    #[cfg(not(windows))]
    std::os::unix::fs::symlink(target, at).unwrap();
}

#[test]
fn list_files_refuses_to_start_inside_skipped_directories_but_grep_does_not() {
    // The workspace itself may sit under a folder with a skipped name.
    let root = workspace("list-skipped").join("target");
    put(&root, "target/out.txt");
    put(&root, ".git/config");
    put(&root, "Node_Modules/pkg/m.js");
    put(&root, "src/target/t");
    put(&root, "src/a.rs");
    let mut refused = vec!["target", ".git", "src/target", "./src/../target"];
    if cfg!(windows) {
        refused.extend(["TARGET", "node_modules/pkg", ".GIT"]);
    }
    for path in refused {
        let out = auto(&root, "list_files", json!({"path": path}));
        assert!(
            out.starts_with("error:") && out.contains("not listed"),
            "{path}: {out}"
        );
    }
    let src = auto(&root, "list_files", json!({"path": "src"}));
    assert_eq!(src, "src/a.rs");
    let found = auto(&root, "grep", json!({"pattern": "x", "path": "target"}));
    assert_eq!(found, "target/out.txt:1:x");
    let _ = fs::remove_dir_all(root.parent().unwrap());
}

#[test]
fn grep_escapes_line_breaks_in_file_names() {
    let root = workspace("grep-escape");
    put(&root, "a\u{2028}b");
    let found = auto(&root, "grep", json!({"pattern": "x"}));
    assert_eq!(found, "a\\u{2028}b:1:x");
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn list_files_withholds_names_that_only_trip_the_scanner_together() {
    let root = workspace("list-joined");
    let first = "1/aws_secret_access_key";
    let second = format!("={}", "a".repeat(40));
    for name in [first, &second] {
        assert!(crate::scanner::scan(name).is_empty(), "{name}");
    }
    let joined = format!("{first}\n{second}");
    assert!(
        !crate::scanner::scan(&joined).is_empty(),
        "fixture must trip"
    );
    put(&root, first);
    put(&root, &second);
    put(&root, "z.txt");
    let out = auto(&root, "list_files", json!({}));
    assert_eq!(out, format!("{first}\n[name withheld]\nz.txt"));
    assert!(crate::scanner::check_outbound(&json!([out])).is_ok());
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn cancelling_mid_walk_stops_reading_a_large_directory() {
    let root = workspace("walk-mid-cancel");
    for n in 0..50 {
        put(&root, &format!("f{n}"));
    }
    type Walk = fn(&Path, &[PathBuf], &Value, &dyn Fn() -> bool) -> Result<String, String>;
    for walk in [list_files as Walk, grep as Walk] {
        let polls = std::cell::Cell::new(0);
        // Cancels on the third poll: after the walk began, while the folder is being read.
        let cancelled = || {
            polls.set(polls.get() + 1);
            polls.get() >= 3
        };
        let out = walk(&root, &[], &json!({"pattern": "x"}), &cancelled);
        assert_eq!(out, Err("cancelled".to_owned()));
        assert_eq!(polls.get(), 3, "kept reading after cancel");
    }
    let _ = fs::remove_dir_all(&root);
}
