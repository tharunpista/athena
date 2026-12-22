use std::fs;
use std::io::Cursor;
use std::path::PathBuf;

use serde_json::json;

use super::*;

fn workspace(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("athena-tools-{}-{label}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir.canonicalize().unwrap()
}

/// Runs one tool with an injected approval reader and returns (result, prompt text).
fn run_with(
    root: &Path,
    mode: WorkMode,
    stdin_tty: bool,
    input: &str,
    name: &str,
    args: serde_json::Value,
) -> (Result<String, AppError>, String) {
    let mut reader = Cursor::new(input.as_bytes().to_vec());
    let mut prompt = Vec::new();
    let call = ToolCall {
        id: "c1".into(),
        name: name.into(),
        arguments: args.to_string(),
    };
    let result = {
        let mut ctx = ToolCtx {
            root,
            mode,
            stdin_tty,
            reader: &mut reader,
            prompt: &mut prompt,
            shell_timeout: Duration::from_secs(20),
            cancel: &CancelFlag::new(),
            protected: &[],
        };
        execute(&mut ctx, &call)
    };
    (result, String::from_utf8(prompt).unwrap())
}

fn auto(root: &Path, name: &str, args: serde_json::Value) -> String {
    run_with(root, WorkMode::Auto, false, "", name, args)
        .0
        .unwrap()
}

#[test]
fn paths_outside_the_root_are_rejected() {
    let root = workspace("paths");
    assert!(resolve(&root, &[], "../escape.txt").is_err());
    assert!(resolve(&root, &[], "a/../../escape.txt").is_err());
    let outside = root.parent().unwrap().join("outside.txt");
    assert!(resolve(&root, &[], outside.to_str().unwrap()).is_err());
    let inside = resolve(&root, &[], "sub/new.txt").unwrap();
    assert!(inside.starts_with(&root));
    let abs_inside = root.join("x.txt");
    assert_eq!(
        resolve(&root, &[], abs_inside.to_str().unwrap()).unwrap(),
        abs_inside
    );
    let out = auto(&root, "read_file", json!({"path": "../escape.txt"}));
    assert!(out.starts_with("error:"), "{out}");
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn dot_dot_in_a_missing_tail_cannot_escape_the_root() {
    let root = workspace("tail");
    assert!(resolve(&root, &[], "missing_dir/../../outside.txt").is_err());
    let out = auto(
        &root,
        "write_file",
        json!({"path": "missing_dir/../../outside.txt", "content": "x"}),
    );
    assert!(out.contains("outside the workspace"), "{out}");
    let out = auto(
        &root,
        "read_file",
        json!({"path": "missing_dir/../../outside.txt"}),
    );
    assert!(out.contains("outside the workspace"), "{out}");
    assert!(!root.parent().unwrap().join("outside.txt").exists());
    // `..` that stays inside the root is fine once normalized.
    assert_eq!(
        resolve(&root, &[], "missing_dir/../inside.txt").unwrap(),
        root.join("inside.txt")
    );
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn read_file_reads_and_enforces_the_size_cap() {
    let root = workspace("cap");
    fs::write(root.join("ok.txt"), "hello").unwrap();
    assert_eq!(auto(&root, "read_file", json!({"path": "ok.txt"})), "hello");
    fs::write(root.join("big.txt"), vec![b'a'; READ_CAP + 1]).unwrap();
    let out = auto(&root, "read_file", json!({"path": "big.txt"}));
    assert!(
        out.starts_with("error:") && out.contains("too large"),
        "{out}"
    );
    fs::write(root.join("bin.dat"), [0xff, 0xfe]).unwrap();
    assert!(auto(&root, "read_file", json!({"path": "bin.dat"})).starts_with("error:"));
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn write_file_creates_parent_directories() {
    let root = workspace("write");
    let args = json!({"path": "a/b/c.txt", "content": "x"});
    let out = auto(&root, "write_file", args);
    assert!(!out.starts_with("error:"), "{out}");
    assert_eq!(fs::read_to_string(root.join("a/b/c.txt")).unwrap(), "x");
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn edit_file_replaces_only_a_unique_match() {
    let root = workspace("edit");
    fs::write(root.join("f.txt"), "alpha beta beta").unwrap();
    let edit = |old: &str, new: &str| {
        let args = json!({"path": "f.txt", "old_string": old, "new_string": new});
        auto(&root, "edit_file", args)
    };
    assert!(
        edit("beta", "x").starts_with("error:"),
        "duplicate must fail"
    );
    assert!(
        edit("gamma", "x").starts_with("error:"),
        "missing must fail"
    );
    let text = |root: &Path| fs::read_to_string(root.join("f.txt")).unwrap();
    assert_eq!(text(&root), "alpha beta beta");
    assert!(!edit("alpha", "omega").starts_with("error:"));
    assert_eq!(text(&root), "omega beta beta");
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn grep_finds_literal_substrings_as_path_line_text() {
    let root = workspace("grep");
    fs::create_dir_all(root.join("d")).unwrap();
    fs::write(root.join("d/a.txt"), "one\ntwo a.c needle\n").unwrap();
    let out = auto(&root, "grep", json!({"pattern": "a.c"}));
    assert!(out.contains("a.txt:2:two a.c needle"), "{out}");
    let none = auto(&root, "grep", json!({"pattern": "abc", "path": "d"}));
    assert!(!none.contains("a.txt"), "literal, not regex: {none}");
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn plan_mode_allows_reads_and_rejects_mutations_as_tool_errors() {
    let root = workspace("plan");
    fs::write(root.join("f.txt"), "data").unwrap();
    let plan = |name: &str, args| run_with(&root, WorkMode::Plan, true, "y\n", name, args).0;
    assert_eq!(plan("read_file", json!({"path": "f.txt"})).unwrap(), "data");
    let attempts = [
        ("write_file", json!({"path": "n.txt", "content": "x"})),
        (
            "edit_file",
            json!({"path": "f.txt", "old_string": "data", "new_string": "x"}),
        ),
        ("shell", json!({"command": "echo hi"})),
    ];
    for (name, args) in attempts {
        let out = plan(name, args).unwrap();
        assert!(
            out.starts_with("error:") && out.contains("plan mode"),
            "{name}: {out}"
        );
    }
    assert!(!root.join("n.txt").exists());
    assert_eq!(fs::read_to_string(root.join("f.txt")).unwrap(), "data");
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn manual_mode_without_a_terminal_blocks_the_run() {
    let root = workspace("blocked");
    for (name, args) in [
        ("write_file", json!({"path": "n.txt", "content": "x"})),
        ("shell", json!({"command": "echo hi"})),
    ] {
        let (result, _) = run_with(&root, WorkMode::Manual, false, "y\n", name, args);
        let err = result.unwrap_err();
        assert!(
            matches!(&err, AppError::ApprovalBlocked(m) if m.contains(name)),
            "{err}"
        );
    }
    assert!(!root.join("n.txt").exists());
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn manual_mode_with_a_terminal_follows_the_answer() {
    let root = workspace("ask");
    let args = || json!({"path": "n.txt", "content": "x"});
    for answer in ["n\n", "\n", "maybe\n", ""] {
        let (result, _) = run_with(&root, WorkMode::Manual, true, answer, "write_file", args());
        assert!(result.unwrap().starts_with("error:"), "{answer:?}");
        assert!(!root.join("n.txt").exists());
    }
    for answer in ["y\n", "YES\n", " Yes \r\n"] {
        let _ = fs::remove_file(root.join("n.txt"));
        let (result, prompt) =
            run_with(&root, WorkMode::Manual, true, answer, "write_file", args());
        assert!(!result.unwrap().starts_with("error:"), "{answer:?}");
        assert!(
            prompt.contains("allow write_file") && prompt.contains("n.txt"),
            "{prompt}"
        );
        assert_eq!(fs::read_to_string(root.join("n.txt")).unwrap(), "x");
    }
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn shell_runs_in_the_workspace_and_reports_output() {
    let root = workspace("shell");
    let approved = |args| {
        run_with(
            &root,
            WorkMode::Manual,
            true,
            "y
",
            "shell",
            args,
        )
        .0
    };
    let out = approved(json!({"command": "echo shell-ok"})).unwrap();
    assert!(out.contains("shell-ok"), "{out}");
    approved(json!({"command": "echo x> marker.txt"})).unwrap();
    assert!(
        root.join("marker.txt").exists(),
        "cwd must be the workspace"
    );
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn shell_timeout_kills_the_child() {
    let root = workspace("timeout");
    let command = if cfg!(windows) {
        "ping -n 20 127.0.0.1 >nul"
    } else {
        "sleep 20"
    };
    let call = ToolCall {
        id: "c".into(),
        name: "shell".into(),
        arguments: json!({"command": command}).to_string(),
    };
    let mut reader = Cursor::new(
        b"y
"
        .to_vec(),
    );
    let mut prompt = Vec::new();
    let mut ctx = ToolCtx {
        root: &root,
        mode: WorkMode::Manual,
        stdin_tty: true,
        reader: &mut reader,
        prompt: &mut prompt,
        shell_timeout: Duration::from_millis(300),
        cancel: &CancelFlag::new(),
        protected: &[],
    };
    let started = std::time::Instant::now();
    let out = execute(&mut ctx, &call).unwrap();
    assert!(
        out.starts_with("error:") && out.contains("timed out"),
        "{out}"
    );
    assert!(started.elapsed() < Duration::from_secs(10));
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn unknown_tools_and_bad_arguments_are_tool_errors() {
    let root = workspace("bad");
    assert!(auto(&root, "nope", json!({})).starts_with("error:"));
    assert!(auto(&root, "read_file", json!({})).starts_with("error:"));
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn cancel_kills_a_running_shell_command() {
    let root = workspace("cancel");
    let command = if cfg!(windows) {
        "ping -n 20 127.0.0.1 >nul"
    } else {
        "sleep 20"
    };
    let call = ToolCall {
        id: "c".into(),
        name: "shell".into(),
        arguments: json!({"command": command}).to_string(),
    };
    let cancel = CancelFlag::new();
    let (mut reader, mut prompt) = (
        Cursor::new(
            b"y
"
            .to_vec(),
        ),
        Vec::new(),
    );
    let mut ctx = ToolCtx {
        root: &root,
        mode: WorkMode::Manual,
        stdin_tty: true,
        reader: &mut reader,
        prompt: &mut prompt,
        shell_timeout: Duration::from_secs(30),
        cancel: &cancel,
        protected: &[],
    };
    let trigger = cancel.clone();
    let timer = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(200));
        trigger.cancel();
    });
    let started = std::time::Instant::now();
    let out = execute(&mut ctx, &call).unwrap();
    timer.join().unwrap();
    assert!(
        out.starts_with("error:") && out.contains("cancelled"),
        "{out}"
    );
    assert!(started.elapsed() < Duration::from_secs(10));
    let _ = fs::remove_dir_all(&root);
}

fn run_and_capture(mut cmd: std::process::Command) -> String {
    let out = cmd.output().unwrap();
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn env_dump_command() -> std::process::Command {
    #[cfg(windows)]
    return shell_command("set");
    #[cfg(not(windows))]
    return shell_command("env");
}

#[test]
fn child_environment_keeps_only_allowlisted_variables() {
    let mut cmd = env_dump_command();
    let secret = "planted-fake-value-0001";
    for name in [
        "ATHENA_API_KEY",
        "ACME_API_KEY",
        "gh_token",
        "DB_SECRET",
        "DB_PASSWORD",
        "AWS_CREDENTIAL",
        "ATHENA_VAULT_PASSPHRASE",
        "CUSTOM_CORP_SECRET",
        "ATHENA_PLAIN_SETTING",
    ] {
        cmd.env(name, secret);
    }
    cmd.env("TERM", "kept-value");
    scrub_env(&mut cmd);
    let dump = run_and_capture(cmd);
    assert!(!dump.contains(secret), "a non-allowlisted variable leaked");
    assert!(
        dump.contains("kept-value"),
        "an allowlisted variable was dropped"
    );
}

/// A program that writes about 126 KB to stderr, then exits 0.
fn stderr_flood_command() -> std::process::Command {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        let mut cmd = std::process::Command::new("cmd");
        cmd.raw_arg(
            "/D /C for /L %i in (1,1,3000) do @echo 0123456789012345678901234567890123456789 1>&2",
        );
        cmd
    }
    #[cfg(not(windows))]
    {
        let mut cmd = std::process::Command::new("sh");
        cmd.args([
            "-c",
            "yes 0123456789012345678901234567890123456789 | head -n 3000 >&2",
        ]);
        cmd
    }
}

#[test]
fn stderr_is_kept_up_to_its_cap_and_the_cut_is_reported() {
    let finished = crate::tools::process::run_program(
        stderr_flood_command(),
        String::new(),
        Duration::from_secs(60),
        &CancelFlag::new(),
    )
    .unwrap_or_else(|_| panic!("the flood program did not finish"));
    assert_eq!(finished.code, Some(0));
    assert!(
        finished.stderr.len() <= 16 * 1024,
        "{}",
        finished.stderr.len()
    );
    assert!(finished.stderr.contains("0123456789"));
    assert!(finished.stderr_truncated);
}

/// Exits 0 at once, leaving a child that holds both pipes open for several seconds.
fn pipe_holding_command() -> std::process::Command {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        let mut cmd = std::process::Command::new("cmd");
        cmd.raw_arg("/D /C echo partial 1>&2 & start /b ping -n 7 127.0.0.1 >nul");
        cmd
    }
    #[cfg(not(windows))]
    {
        let mut cmd = std::process::Command::new("sh");
        cmd.args(["-c", "echo partial >&2; sleep 6 &"]);
        cmd
    }
}

#[test]
fn a_held_stderr_pipe_is_reported_as_cut_and_both_waits_share_one_grace() {
    let started = std::time::Instant::now();
    let finished = crate::tools::process::run_program(
        pipe_holding_command(),
        String::new(),
        Duration::from_secs(60),
        &CancelFlag::new(),
    )
    .unwrap_or_else(|_| panic!("the program did not finish"));
    let took = started.elapsed();
    assert_eq!(finished.code, Some(0));
    assert!(finished.stderr.contains("partial"), "{}", finished.stderr);
    assert!(
        finished.stderr_truncated,
        "an unfinished drain is a cut stream"
    );
    assert!(took < Duration::from_millis(3500), "{took:?}");
}

#[test]
fn official_cli_config_directories_pass_and_secret_names_do_not() {
    let mut cmd = std::process::Command::new("unused");
    let planted = [
        ("CODEX_HOME", "/cfg/codex"),
        ("CLAUDE_CONFIG_DIR", "/cfg/claude"),
        ("XDG_CONFIG_HOME", "/cfg/xdg"),
        ("GEMINI_CLI_HOME", "/cfg/gemini"),
        ("XDG_STATE_HOME", "/cfg/state"),
        ("XDG_CACHE_HOME", "/cfg/cache"),
        ("OPENAI_API_KEY", "planted-fake-value-0004"),
        ("CODEX_TOKEN", "planted-fake-value-0005"),
        ("GEMINI_SECRET", "planted-fake-value-0006"),
        ("ATHENA_HOME", "planted-fake-value-0007"),
    ];
    for (name, value) in planted {
        cmd.env(name, value);
    }
    scrub_env(&mut cmd);
    let kept: Vec<(String, Option<String>)> = cmd
        .get_envs()
        .map(|(name, value)| {
            (
                name.to_string_lossy().into_owned(),
                value.map(|v| v.to_string_lossy().into_owned()),
            )
        })
        .collect();
    for (name, value) in &planted[..6] {
        assert!(
            kept.iter()
                .any(|(n, v)| n == name && v.as_deref() == Some(*value)),
            "{name} was dropped"
        );
    }
    for (name, _) in &planted[6..] {
        assert!(
            !kept.iter().any(|(n, _)| n == name),
            "{name} was passed through"
        );
    }
}

#[test]
fn only_the_named_runtime_basics_are_allowed() {
    for name in [
        "AWS_SECRET_ACCESS_KEY",
        "MY_KEY",
        "KEYBOARD",
        "ATHENA_PLAIN_SETTING",
    ] {
        assert!(!is_allowed_name(name), "{name}");
    }
    for name in ["PATH", "SYSTEMROOT", "TEMP"] {
        assert!(is_allowed_name(name), "{name}");
    }
    assert_eq!(is_allowed_name("Path"), cfg!(windows));
}

const PROBE_FLAG: &str = "ATHENA_ENV_PROBE_CHILD";
const DUMP_BEGIN: &str = "----ENV-DUMP-BEGIN----";
const DUMP_END: &str = "----ENV-DUMP-END----";

/// Runs only as the child of `parent_inherits_no_unlisted_secret`: it starts a real child through
/// the production path and prints the environment that child saw.
#[test]
fn env_probe_child() {
    if std::env::var_os(PROBE_FLAG).is_none() {
        return;
    }
    let cancel = CancelFlag::new();
    let finished = crate::tools::process::run_program(
        env_dump_command(),
        String::new(),
        Duration::from_secs(20),
        &cancel,
    )
    .unwrap_or_else(|_| panic!("the probe child could not run"));
    println!("{DUMP_BEGIN}\n{}\n{DUMP_END}", finished.stdout);
}

/// A secret the parent process inherits (not set on the command) never reaches a grandchild.
#[test]
fn parent_inherits_no_unlisted_secret() {
    let names = ["CUSTOM_CORP_SECRET", "INTERNAL_AUTH_PASS"];
    let values = ["planted-fake-value-0002", "planted-fake-value-0003"];
    let mut probe = std::process::Command::new(std::env::current_exe().unwrap());
    probe
        .args(["tools::tests::env_probe_child", "--exact", "--nocapture"])
        .env(PROBE_FLAG, "1");
    for (name, value) in names.iter().zip(values) {
        probe.env(name, value);
    }
    let out = probe.output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    let dump = text
        .split_once(DUMP_BEGIN)
        .and_then(|(_, rest)| rest.split_once(DUMP_END))
        .map(|(dump, _)| dump.to_owned())
        .unwrap_or_else(|| panic!("no dump from the probe: {text}"));
    assert!(
        dump.to_ascii_uppercase().contains("PATH="),
        "the dump is not real: {dump}"
    );
    for leaked in names.iter().chain(values.iter()) {
        assert!(!dump.contains(leaked), "{leaked} reached the child");
    }
}

fn protected_workspace(label: &str) -> (PathBuf, PathBuf) {
    let root = workspace(label);
    let home = root.join("athena-home");
    fs::create_dir_all(&home).unwrap();
    fs::write(home.join("credentials.vault"), "x").unwrap();
    (root, home.canonicalize().unwrap())
}

#[test]
fn paths_inside_se_home_are_rejected_directly_and_via_dot_dot() {
    let (root, home) = protected_workspace("protected");
    let guard = [home.clone()];
    for rel in [
        "athena-home/credentials.vault",
        "athena-home/new.txt",
        "athena-home",
        "docs/../athena-home/credentials.vault",
        "athena-home/missing/../../athena-home/x",
    ] {
        let err = resolve(&root, &guard, rel).unwrap_err();
        assert!(err.contains("protected location"), "{rel}: {err}");
    }
    let absolute = home.join("credentials.vault");
    assert!(resolve(&root, &guard, absolute.to_str().unwrap()).is_err());
    // The same paths are fine when nothing is protected, so the guard is what rejected them.
    assert!(resolve(&root, &[], "athena-home/credentials.vault").is_ok());
    assert!(resolve(&root, &guard, "docs/ok.txt").is_ok());
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn protected_dir_that_does_not_exist_yet_is_still_guarded() {
    let root = workspace("protected-missing");
    let guard = [root.join("later-home")];
    assert!(resolve(&root, &guard, "later-home/credentials.vault").is_err());
    assert!(resolve(&root, &guard, "other/file.txt").is_ok());
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn file_tools_and_grep_refuse_se_home() {
    let (root, home) = protected_workspace("protected-tools");
    fs::write(root.join("plain.txt"), "needle").unwrap();
    fs::write(home.join("note.txt"), "needle").unwrap();
    let guard = [home];
    let run = |name: &str, args: serde_json::Value| {
        let mut reader = Cursor::new(Vec::new());
        let mut prompt = Vec::new();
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
            name: name.into(),
            arguments: args.to_string(),
        };
        execute(&mut ctx, &call).unwrap()
    };
    assert!(run("read_file", json!({"path": "athena-home/note.txt"})).starts_with("error:"));
    let write = json!({"path": "athena-home/n.txt", "content": "x"});
    assert!(run("write_file", write).starts_with("error:"));
    let found = run("grep", json!({"pattern": "needle"}));
    assert!(
        found.contains("plain.txt") && !found.contains("athena-home"),
        "{found}"
    );
    let _ = fs::remove_dir_all(&root);
}

#[cfg(windows)]
fn link(target: &Path, at: &Path) -> std::io::Result<()> {
    std::os::windows::fs::symlink_dir(target, at)
}

#[cfg(not(windows))]
fn link(target: &Path, at: &Path) -> std::io::Result<()> {
    std::os::unix::fs::symlink(target, at)
}

#[test]
fn dangling_and_escaping_symlinks_are_refused_at_any_component() {
    let root = workspace("symlinks");
    let outside = workspace("symlinks-outside");
    let inside_dir = root.join("real");
    fs::create_dir_all(&inside_dir).unwrap();
    if let Err(e) = link(&outside, &root.join("escape")) {
        eprintln!("SKIPPED: cannot create symlinks here ({:?})", e.kind());
        return;
    }
    link(&root.join("not-there"), &root.join("dangling")).unwrap();
    link(&inside_dir, &root.join("fine")).unwrap();
    for rel in [
        "escape",
        "escape/file.txt",
        "dangling",
        "dangling/new.txt",
        "dangling/a/b/c.txt",
        "fine/../escape/x",
    ] {
        assert!(resolve(&root, &[], rel).is_err(), "{rel}");
    }
    assert!(resolve(&root, &[], "fine/file.txt").is_ok());
    let _ = fs::remove_dir_all(&root);
    let _ = fs::remove_dir_all(&outside);
}

/// Directory junctions need no privilege on Windows, so this covers the dangling case where
/// real symlinks cannot be created.
#[cfg(windows)]
#[test]
fn dangling_junction_is_refused() {
    let root = workspace("junction");
    let target = workspace("junction-target");
    let made = std::process::Command::new("cmd")
        .arg("/C")
        .arg("mklink")
        .arg("/J")
        .arg(root.join("dj"))
        .arg(&target)
        .output()
        .unwrap();
    if !made.status.success() {
        eprintln!("SKIPPED: cannot create a junction here");
        return;
    }
    assert!(
        resolve(&root, &[], "dj/ok.txt").is_err(),
        "live junction to outside escapes"
    );
    fs::remove_dir_all(&target).unwrap();
    assert!(resolve(&root, &[], "dj").is_err());
    assert!(resolve(&root, &[], "dj/new.txt").is_err());
    let _ = fs::remove_dir(root.join("dj"));
    let _ = fs::remove_dir_all(&root);
}

// ---- shell guard: ATHENA_HOME must not be reachable by naming it in a command ----

/// Like `run_with` with every shell call approved, but with a protected set.
fn approved_protected(root: &Path, protected: &[PathBuf], command: &str) -> String {
    let (mut reader, mut prompt) = (
        Cursor::new(
            b"y
"
            .to_vec(),
        ),
        Vec::new(),
    );
    let call = ToolCall {
        id: "c1".into(),
        name: "shell".into(),
        arguments: json!({ "command": command }).to_string(),
    };
    let mut ctx = ToolCtx {
        root,
        mode: WorkMode::Manual,
        stdin_tty: true,
        reader: &mut reader,
        prompt: &mut prompt,
        shell_timeout: Duration::from_secs(20),
        cancel: &CancelFlag::new(),
        protected,
    };
    execute(&mut ctx, &call).unwrap()
}

fn no_env(_: &str) -> Option<String> {
    None
}

const BS: char = '\\';

#[test]
fn shell_naming_se_home_is_refused_and_never_spawned() {
    let (root, home) = protected_workspace("shell-guard");
    let abs = home.display().to_string();
    let shouting = abs.to_uppercase();
    let swapped = abs.replace(BS, "/");
    let doubled = abs.replace(BS, "\\\\");
    let names = [
        format!("type {abs}{BS}credentials.vault"),
        format!("type {shouting}{BS}CREDENTIALS.VAULT"),
        format!("cat {swapped}/credentials.vault"),
        format!("cat {doubled}{BS}credentials.vault"),
        format!("type %ATHENA_HOME%{BS}credentials.vault"),
        format!("type %athena_home%{BS}credentials.vault"),
        "cat $ATHENA_HOME/credentials.vault".to_owned(),
        "cat ${ATHENA_HOME}/credentials.vault".to_owned(),
        format!("type $env:ATHENA_HOME{BS}credentials.vault"),
        format!("type athena-home{BS}credentials.vault"),
        "cat ./athena-home/credentials.vault".to_owned(),
        "cat sub/../athena-home/credentials.vault".to_owned(),
        "cat \"athena-home/credentials.vault\"".to_owned(),
        "cat <athena-home/credentials.vault".to_owned(),
    ];
    for (n, name) in names.iter().enumerate() {
        let marker = format!("spawned{n}.txt");
        let out = approved_protected(
            &root,
            std::slice::from_ref(&home),
            &format!("echo x> {marker} & {name}"),
        );
        assert!(
            out.starts_with("error:") && out.contains("protected"),
            "{name} -> {out}"
        );
        assert!(
            !root.join(&marker).exists(),
            "spawned despite refusal: {name}"
        );
    }
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn shell_without_protected_names_still_runs_with_a_protected_set() {
    let (root, home) = protected_workspace("shell-ok");
    let out = approved_protected(&root, &[home], "echo fine> ok.txt");
    assert!(out.starts_with("exit code: 0"), "{out}");
    assert!(root.join("ok.txt").exists());
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn shell_guard_expands_env_references_and_tilde() {
    let (root, home) = protected_workspace("shell-env");
    let fake_profile = root.join("profile");
    let dot_athena = fake_profile.join(".athena");
    let lookup = |name: &str| match name {
        "MYDIR" => Some(home.display().to_string()),
        "USERPROFILE" | "HOME" => Some(fake_profile.display().to_string()),
        _ => None,
    };
    let protected = [home.clone(), dot_athena];
    for command in [
        format!("type %MYDIR%{BS}x"),
        "cat $MYDIR/x".to_owned(),
        "cat ${MYDIR}/x".to_owned(),
        format!("type $env:MYDIR{BS}x"),
        "cat ~/.athena/x".to_owned(),
        format!("type %USERPROFILE%{BS}.athena{BS}x"),
        "cat $HOME/.athena/x".to_owned(),
    ] {
        assert!(
            shell_blocked(&command, &root, &protected, &lookup).is_some(),
            "{command}"
        );
    }
    for command in [
        "echo %UNSET% $UNSET ~ 100%",
        "cat ~/notes.txt",
        "dir profile",
    ] {
        assert!(
            shell_blocked(command, &root, &protected, &lookup).is_none(),
            "{command}"
        );
    }
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn shell_guard_ignores_an_empty_protected_set_and_plain_commands() {
    let root = workspace("shell-plain");
    assert!(shell_blocked("echo hi && dir sub/dir", &root, &[], &no_env).is_none());
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn child_environment_never_inherits_se_home() {
    let mut cmd = env_dump_command();
    cmd.env("ATHENA_HOME", "planted-home-dir-0001");
    scrub_env(&mut cmd);
    assert!(!run_and_capture(cmd).contains("planted-home-dir-0001"));
}

/// Windows runs this with a directory junction (no privilege needed); unix with a symlink.
#[test]
fn shell_refuses_a_link_that_resolves_into_se_home() {
    let (root, home) = protected_workspace("shell-link");
    let at = root.join("lnk");
    #[cfg(windows)]
    let made = std::process::Command::new("cmd")
        .arg("/C")
        .arg("mklink")
        .arg("/J")
        .arg(&at)
        .arg(&home)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    #[cfg(not(windows))]
    let made = link(&home, &at).is_ok();
    if !made {
        eprintln!("SKIPPED: cannot create a junction or symlink here");
        let _ = fs::remove_dir_all(&root);
        return;
    }
    // Each shell needs its own path separator: `\` is a literal character to sh, so the
    // guard would never see the link there.
    #[cfg(windows)]
    let command = format!("echo x> spawned.txt & type lnk{BS}credentials.vault");
    #[cfg(not(windows))]
    let command = "echo x > spawned.txt; cat lnk/credentials.vault".to_owned();
    let out = approved_protected(&root, &[home], &command);
    assert!(
        out.starts_with("error:") && out.contains("protected"),
        "{out}"
    );
    assert!(!root.join("spawned.txt").exists());
    #[cfg(windows)]
    let _ = fs::remove_dir(&at);
    let _ = fs::remove_dir_all(&root);
}

mod diff;
mod more;
mod typeahead;

#[test]
fn auto_mode_refuses_a_shell_call_that_nobody_approved() {
    let root = workspace("auto-shell");
    let marker = json!({"command": "echo x> marker.txt"});
    // No terminal: the run is blocked and nothing is spawned.
    let (result, _) = run_with(&root, WorkMode::Auto, false, "y\n", "shell", marker.clone());
    assert!(
        matches!(result, Err(AppError::ApprovalBlocked(_))),
        "{result:?}"
    );
    // A terminal that answers no: a tool error, nothing is spawned.
    let (result, prompt) = run_with(&root, WorkMode::Auto, true, "n\n", "shell", marker.clone());
    assert!(result.unwrap().starts_with("error: user denied shell"));
    assert!(prompt.contains("allow shell"), "{prompt}");
    assert!(!root.join("marker.txt").exists(), "a refused command ran");
    // An explicit yes runs it.
    let (result, _) = run_with(&root, WorkMode::Auto, true, "y\n", "shell", marker);
    assert!(!result.unwrap().starts_with("error:"));
    assert!(root.join("marker.txt").exists());
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn auto_mode_still_runs_file_tools_without_a_prompt() {
    let root = workspace("auto-files");
    let (result, prompt) = run_with(
        &root,
        WorkMode::Auto,
        false,
        "",
        "write_file",
        json!({"path": "n.txt", "content": "x"}),
    );
    assert!(!result.unwrap().starts_with("error:"));
    assert!(prompt.is_empty(), "{prompt}");
    assert_eq!(fs::read_to_string(root.join("n.txt")).unwrap(), "x");
    let _ = fs::remove_dir_all(&root);
}
