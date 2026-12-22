//! Tests for the change shown before a file edit is approved.

use super::*;

fn manual(root: &Path, name: &str, args: serde_json::Value, answer: &str) -> (String, String) {
    let (out, prompt) = run_with(root, WorkMode::Manual, true, answer, name, args);
    (out.unwrap(), prompt)
}

fn write(root: &Path, path: &str, content: &str, answer: &str) -> (String, String) {
    let args = json!({"path": path, "content": content});
    manual(root, "write_file", args, answer)
}

fn read(root: &Path, path: &str) -> String {
    fs::read_to_string(root.join(path)).unwrap()
}

#[test]
fn overwrite_shows_removed_and_added_lines_only() {
    let root = workspace("diff-over");
    fs::write(root.join("f.txt"), "keep1\nold line\nkeep2\n").unwrap();
    let (out, prompt) = write(&root, "f.txt", "keep1\nnew line\nkeep2\n", "y\n");
    assert!(prompt.contains("allow write_file \"f.txt\""), "{prompt}");
    assert!(prompt.contains("@@ line 2 @@"), "{prompt}");
    assert!(
        prompt.contains("\n  - old line\n  + new line\n"),
        "{prompt}"
    );
    assert!(!prompt.contains("keep"), "{prompt}");
    assert!(
        prompt.ends_with("\nallow write_file \"f.txt\" (+1 -1) [y/N] "),
        "{prompt}"
    );
    assert!(out.starts_with("wrote "), "{out}");
    assert_eq!(read(&root, "f.txt"), "keep1\nnew line\nkeep2\n");
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn new_file_shows_its_content_and_an_empty_one_says_so() {
    let root = workspace("diff-new");
    let (_, prompt) = write(&root, "a/n.txt", "one\ntwo\n", "n\n");
    assert!(prompt.contains("(new file)"), "{prompt}");
    assert!(prompt.contains("\n  + one\n  + two\n"), "{prompt}");
    assert!(!root.join("a").exists(), "denied, so nothing is created");
    let (_, prompt) = write(&root, "e.txt", "", "y\n");
    assert!(prompt.contains("(new file)"), "{prompt}");
    assert_eq!(read(&root, "e.txt"), "");
    let (_, prompt) = write(&root, "e.txt", "", "n\n");
    assert!(prompt.contains("(no changes)"), "{prompt}");
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn edit_shows_the_whole_changed_lines_and_applies_them() {
    let root = workspace("diff-edit");
    fs::write(root.join("f.txt"), "a\nlet x = 1;\nb\n").unwrap();
    let args = json!({"path": "f.txt", "old_string": "1", "new_string": "2"});
    let (out, prompt) = manual(&root, "edit_file", args, "y\n");
    assert!(prompt.contains("allow edit_file \"f.txt\""), "{prompt}");
    assert!(
        prompt.contains("\n  - let x = 1;\n  + let x = 2;\n"),
        "{prompt}"
    );
    assert_eq!(out, "edited 1 occurrence");
    assert_eq!(read(&root, "f.txt"), "a\nlet x = 2;\nb\n");
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn an_edit_that_cannot_apply_is_a_tool_error_without_a_prompt() {
    let root = workspace("diff-noapply");
    fs::write(root.join("f.txt"), "x x").unwrap();
    for (path, old) in [
        ("f.txt", "x"),
        ("f.txt", "zz"),
        ("f.txt", ""),
        ("no.txt", "x"),
    ] {
        let args = json!({"path": path, "old_string": old, "new_string": "y"});
        let (out, prompt) = manual(&root, "edit_file", args, "y\n");
        assert!(out.starts_with("error:"), "{path} {old:?}: {out}");
        assert!(prompt.is_empty(), "{prompt}");
    }
    let (out, prompt) = manual(&root, "write_file", json!({"path": "f.txt"}), "y\n");
    assert!(out.contains("missing string argument"), "{out}");
    assert!(prompt.is_empty(), "{prompt}");
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn carriage_return_and_final_newline_changes_are_visible() {
    let root = workspace("diff-eol");
    fs::write(root.join("f.txt"), "a\r\n").unwrap();
    let (_, prompt) = write(&root, "f.txt", "a\n", "n\n");
    assert!(prompt.contains("\n  - a\\x0d\n  + a\n"), "{prompt}");
    fs::write(root.join("f.txt"), "a\n").unwrap();
    let (_, prompt) = write(&root, "f.txt", "a", "n\n");
    assert!(
        prompt.contains("\n  - a\n  + a\n  \\ no newline at end of file\n"),
        "{prompt}"
    );
    // The common suffix must not overlap the common prefix.
    fs::write(root.join("f.txt"), "a\na\n").unwrap();
    let (_, prompt) = write(&root, "f.txt", "a\n", "n\n");
    // Unix puts a warning line between the diff and the question.
    assert!(prompt.contains("@@ line 2 @@\n  - a\n"), "{prompt}");
    assert!(!prompt.contains("\n  + "), "{prompt}");
    assert!(prompt.ends_with("(+0 -1) [y/N] "), "{prompt}");
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn invisible_and_bidi_characters_are_visible_in_content_path_and_shell() {
    let root = workspace("diff-bidi");
    let hidden = [
        '\u{ad}',
        '\u{a0}',
        '\u{200b}',
        '\u{200d}',
        '\u{2028}',
        '\u{202e}',
        '\u{2066}',
        '\u{3164}',
        '\u{fe0f}',
        '\u{feff}',
        '\u{e0041}',
    ];
    let text: String = hidden.iter().collect();
    let (_, in_content) = write(&root, "f.txt", &text, "n\n");
    let (_, in_path) = write(&root, &format!("f{text}.txt"), "x", "n\n");
    let command = json!({"command": format!("echo {text}")});
    let (_, in_shell) = manual(&root, "shell", command, "n\n");
    for prompt in [in_content, in_path, in_shell] {
        for c in hidden {
            assert!(!prompt.contains(c), "{:x}: {prompt:?}", c as u32);
            let shown = if c == '\u{ad}' || c == '\u{a0}' {
                format!("\\x{:02x}", c as u32)
            } else {
                format!("\\u{{{:x}}}", c as u32)
            };
            assert!(prompt.contains(&shown), "{shown}: {prompt}");
        }
    }
    // A newline in the path cannot forge a diff line.
    let (_, prompt) = write(&root, "a\n  - forged", "x", "n\n");
    assert!(prompt.contains("\"a\\x0a  - forged\""), "{prompt}");
    // Ordinary non-ASCII text stays readable.
    let (_, prompt) = write(&root, "u.txt", "héllo 日本 e\u{301}", "n\n");
    assert!(prompt.contains("héllo 日本 e\u{301}"), "{prompt}");
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn a_very_large_change_is_shown_in_full_and_can_be_approved() {
    let root = workspace("diff-large");
    let lines = |tag: &str| -> String { (0..20_000).map(|n| format!("{tag}{n}\n")).collect() };
    let (old, new) = (lines("old"), lines("new"));
    assert!(old.len() > 100_000 && old.len() < READ_CAP);
    fs::write(root.join("f"), &old).unwrap();
    let (out, prompt) = write(&root, "f", &new, "y\n");
    assert!(out.starts_with("wrote "), "{out}");
    assert!(!prompt.contains("hidden"), "truncated");
    for line in ["  - old0\n", "  - old19999\n", "  + new19999\n"] {
        assert!(prompt.contains(line), "{line}");
    }
    assert!(prompt.ends_with("\nallow write_file \"f\" (+20000 -20000) [y/N] "));
    assert_eq!(read(&root, "f"), new);
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn a_text_file_over_the_read_cap_is_still_shown_and_changed() {
    let root = workspace("diff-bigold");
    let old = "x\n".repeat(READ_CAP) + "tail\n";
    fs::write(root.join("big"), &old).unwrap();
    let args = json!({"path": "big", "old_string": "tail", "new_string": "end\nmore"});
    let (out, prompt) = manual(&root, "edit_file", args, "y\n");
    assert_eq!(out, "edited 1 occurrence");
    assert!(prompt.contains("  - tail\n  + end\n  + more\n"), "{prompt}");
    assert!(
        prompt.ends_with("allow edit_file \"big\" (+2 -1) [y/N] "),
        "{prompt}"
    );
    let (out, prompt) = write(&root, "big", "small\n", "y\n");
    assert!(out.starts_with("wrote "), "{out}");
    let summary = format!("allow write_file \"big\" (+1 -{}) [y/N] ", READ_CAP + 2);
    assert!(prompt.ends_with(&summary), "{summary}");
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn an_existing_target_that_cannot_be_shown_is_denied() {
    let root = workspace("diff-unshown");
    fs::write(root.join("bin"), [0xff, 0xfe]).unwrap();
    fs::create_dir(root.join("dir")).unwrap();
    for (path, why) in [("bin", "not valid UTF-8"), ("dir", "not a regular file")] {
        let edit = json!({"path": path, "old_string": "a", "new_string": "b"});
        for (out, prompt) in [
            write(&root, path, "new", "y\n"),
            manual(&root, "edit_file", edit, "y\n"),
        ] {
            assert!(out.starts_with("error:") && out.contains(why), "{out}");
            assert!(
                prompt.contains(why) && prompt.contains("denied") && !prompt.contains("[y/N]"),
                "{prompt}"
            );
        }
    }
    assert_eq!(fs::read(root.join("bin")).unwrap(), [0xff, 0xfe]);
    // Auto mode does not show anything, so it still overwrites.
    let out = auto(
        &root,
        "write_file",
        json!({"path": "bin", "content": "new"}),
    );
    assert!(out.starts_with("wrote "), "{out}");
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn outside_protected_and_link_escaping_files_are_never_displayed() {
    let (root, home) = protected_workspace("diff-guard");
    let outside = workspace("diff-guard-outside");
    fs::write(outside.join("s.txt"), "TOPSECRET").unwrap();
    fs::write(home.join("s.txt"), "TOPSECRET").unwrap();
    let at = root.join("lnk");
    #[cfg(windows)]
    let linked = std::process::Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(&at)
        .arg(&outside)
        .output()
        .is_ok_and(|o| o.status.success());
    #[cfg(not(windows))]
    let linked = link(&outside, &at).is_ok();
    assert!(linked, "cannot create a junction or symlink here");
    let absolute = outside.join("s.txt").display().to_string();
    for path in [absolute.as_str(), "lnk/s.txt", "athena-home/s.txt"] {
        for (name, args) in [
            ("write_file", json!({"path": path, "content": "x"})),
            (
                "edit_file",
                json!({"path": path, "old_string": "TOP", "new_string": "x"}),
            ),
        ] {
            let mut reader = Cursor::new(b"y\n".to_vec());
            let mut prompt = Vec::new();
            let mut ctx = ToolCtx {
                root: &root,
                mode: WorkMode::Manual,
                stdin_tty: true,
                reader: &mut reader,
                prompt: &mut prompt,
                shell_timeout: Duration::from_secs(20),
                cancel: &CancelFlag::new(),
                protected: std::slice::from_ref(&home),
            };
            let call = ToolCall {
                id: "c".into(),
                name: name.into(),
                arguments: args.to_string(),
            };
            let out = execute(&mut ctx, &call).unwrap();
            assert!(out.starts_with("error:"), "{name} {path}: {out}");
            assert!(!out.contains("TOPSECRET"), "{out}");
            assert!(prompt.is_empty(), "{name} {path} prompted");
        }
    }
    assert_eq!(read(&outside, "s.txt"), "TOPSECRET");
    #[cfg(windows)]
    let _ = fs::remove_dir(&at);
    let _ = fs::remove_dir_all(&root);
    let _ = fs::remove_dir_all(&outside);
}

/// Runs `meddle` when the prompt is flushed, that is, while the user is deciding.
struct Meddle<F: FnMut()>(F);

impl<F: FnMut()> std::io::Write for Meddle<F> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        (self.0)();
        Ok(())
    }
}

fn approve_while(root: &Path, name: &str, args: serde_json::Value, meddle: impl FnMut()) -> String {
    let mut prompt = Meddle(meddle);
    decide(root, name, args, &mut prompt, &CancelFlag::new())
}

/// Answers `y` to whatever `prompt` receives.
fn decide(
    root: &Path,
    name: &str,
    args: serde_json::Value,
    prompt: &mut dyn std::io::Write,
    cancel: &CancelFlag,
) -> String {
    let mut reader = Cursor::new(b"y\n".to_vec());
    let mut ctx = ToolCtx {
        root,
        mode: WorkMode::Manual,
        stdin_tty: true,
        reader: &mut reader,
        prompt,
        shell_timeout: Duration::from_secs(20),
        cancel,
        protected: &[],
    };
    let call = ToolCall {
        id: "c".into(),
        name: name.into(),
        arguments: args.to_string(),
    };
    execute(&mut ctx, &call).unwrap()
}

#[test]
fn a_file_changed_during_the_prompt_is_not_written() {
    let root = workspace("diff-race");
    let file = root.join("f.txt");
    let write = || json!({"path": "f.txt", "content": "mine"});
    let edit = json!({"path": "f.txt", "old_string": "old", "new_string": "mine"});
    for (name, args) in [("write_file", write()), ("edit_file", edit)] {
        fs::write(&file, "old").unwrap();
        let out = approve_while(&root, name, args, || {
            fs::write(&file, "old, theirs").unwrap()
        });
        assert!(
            out.starts_with("error:") && out.contains("changed"),
            "{out}"
        );
        assert_eq!(read(&root, "f.txt"), "old, theirs");
    }
    let out = approve_while(&root, "write_file", write(), || {
        let _ = fs::remove_file(&file); // the hook runs at every flush
    });
    assert!(
        out.starts_with("error:") && out.contains("changed"),
        "{out}"
    );
    assert!(!file.exists());
    let out = approve_while(&root, "write_file", write(), || {
        fs::write(&file, "theirs").unwrap()
    });
    assert!(
        out.starts_with("error:") && out.contains("changed"),
        "{out}"
    );
    assert_eq!(read(&root, "f.txt"), "theirs");
    let _ = fs::remove_dir_all(&root);
}

/// The target label shown for `path`, taken from the header and checked against the summary.
fn shown_as(root: &Path, path: &str, label: &str) {
    let (_, prompt) = write(root, path, "x", "n\n");
    let header = format!("\x1b[0m\nwrite_file {label}");
    assert!(prompt.starts_with(&header), "{header}: {prompt}");
    let summary = format!("\nallow write_file {label} (+1 -");
    assert!(prompt.contains(&summary), "{summary}: {prompt}");
}

#[test]
fn a_target_that_resolves_elsewhere_is_named() {
    let root = workspace("diff-real");
    fs::create_dir_all(root.join(".git")).unwrap();
    fs::create_dir_all(root.join("docs")).unwrap();
    fs::write(root.join(".git/config"), "c").unwrap();
    let dotted = "\"docs/../.git/config\" -> \".git/config\"";
    shown_as(&root, "docs/../.git/config", dotted);
    shown_as(&root, ".git/config", "\".git/config\"");
    let at = root.join("jn");
    #[cfg(windows)]
    let linked = std::process::Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(&at)
        .arg(root.join(".git"))
        .output()
        .is_ok_and(|o| o.status.success());
    #[cfg(not(windows))]
    let linked = link(&root.join(".git"), &at).is_ok();
    assert!(linked, "cannot create a junction or symlink here");
    shown_as(&root, "jn/config", "\"jn/config\" -> \".git/config\"");
    #[cfg(windows)]
    let _ = fs::remove_dir(&at);
    let _ = fs::remove_dir_all(&root);
}

#[cfg(unix)]
#[test]
fn a_file_symlink_is_named_by_its_target() {
    let root = workspace("diff-symlink");
    fs::create_dir_all(root.join(".git")).unwrap();
    fs::write(root.join(".git/config"), "c").unwrap();
    link(&root.join(".git/config"), &root.join("notes.md")).unwrap();
    shown_as(&root, "notes.md", "\"notes.md\" -> \".git/config\"");
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn a_quote_in_a_path_cannot_forge_the_arrow() {
    let root = workspace("diff-quote");
    let (_, prompt) = write(&root, "a' -> b", "x", "n\n");
    assert!(prompt.contains("\"a' -> b\""), "{prompt}");
    let args = json!({"path": "q\" -> \"r", "content": "x"});
    let (_, prompt) = manual(&root, "write_file", args, "n\n");
    assert!(!prompt.contains("q\" -> \"r"), "{prompt}");
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn every_approval_output_starts_with_a_colour_reset() {
    let root = workspace("diff-reset");
    fs::write(root.join("bin"), [0xff]).unwrap();
    fs::write(root.join("f"), "a").unwrap();
    for (name, args) in [
        ("write_file", json!({"path": "n", "content": "x"})),
        (
            "edit_file",
            json!({"path": "f", "old_string": "a", "new_string": "b"}),
        ),
        ("shell", json!({"command": "echo hi"})),
        ("write_file", json!({"path": "bin", "content": "x"})),
    ] {
        let (_, prompt) = manual(&root, name, args, "n\n");
        assert!(prompt.starts_with("\x1b[0m"), "{name}: {prompt:?}");
    }
    let _ = fs::remove_dir_all(&root);
}

/// Cancels on the first write, like a Ctrl+C while a long change scrolls past.
struct CancelOnWrite {
    cancel: CancelFlag,
    seen: Vec<u8>,
}

impl std::io::Write for CancelOnWrite {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.cancel.cancel();
        self.seen.extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
fn a_cancel_during_the_prompt_never_writes_or_spawns() {
    let root = workspace("diff-cancel");
    for (name, args) in [
        ("write_file", json!({"path": "n", "content": "x"})),
        ("shell", json!({"command": "echo x> n"})),
    ] {
        let cancel = CancelFlag::new();
        // The only flush follows the question: the Ctrl+C lands while the user answers.
        let mut flushes = 0;
        let mut prompt = Meddle(|| {
            flushes += 1;
            cancel.cancel();
        });
        let out = decide(&root, name, args, &mut prompt, &cancel);
        assert_eq!(flushes, 1, "{name}: the question was not reached");
        let expected = if name == "shell" {
            "error: user denied shell"
        } else {
            "error: cancelled"
        };
        assert_eq!(out, expected, "{name}");
        assert!(!root.join("n").exists(), "{name} ran after a cancel");
    }
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn a_cancel_stops_a_long_change_from_printing() {
    let root = workspace("diff-cancel-print");
    // One huge line, so stopping cannot depend on line breaks.
    let content = "a".repeat(1 << 20);
    let cancel = CancelFlag::new();
    let mut prompt = CancelOnWrite {
        cancel: cancel.clone(),
        seen: Vec::new(),
    };
    let args = json!({"path": "n", "content": content});
    let out = decide(&root, "write_file", args, &mut prompt, &cancel);
    assert!(out.starts_with("error: cancelled"), "{out}");
    assert!(prompt.seen.len() < 100_000, "{}", prompt.seen.len());
    assert!(!String::from_utf8_lossy(&prompt.seen).contains("[y/N]"));
    assert!(!root.join("n").exists());
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn a_cancelled_edit_in_auto_mode_writes_nothing() {
    let root = workspace("diff-cancel-auto");
    fs::write(root.join("f"), "a").unwrap();
    let cancel = CancelFlag::new();
    cancel.cancel();
    let args = json!({"path": "f", "old_string": "a", "new_string": "b"});
    let mut prompt = Vec::new();
    for mode in [WorkMode::Auto, WorkMode::Manual] {
        let mut reader = Cursor::new(b"y\n".to_vec());
        let mut ctx = ToolCtx {
            root: &root,
            mode,
            stdin_tty: true,
            reader: &mut reader,
            prompt: &mut prompt,
            shell_timeout: Duration::from_secs(20),
            cancel: &cancel,
            protected: &[],
        };
        let call = ToolCall {
            id: "c".into(),
            name: "edit_file".into(),
            arguments: args.to_string(),
        };
        assert_eq!(execute(&mut ctx, &call).unwrap(), "error: cancelled");
    }
    assert!(prompt.is_empty());
    assert_eq!(read(&root, "f"), "a");
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn a_file_with_nul_bytes_is_binary_and_denied() {
    let root = workspace("diff-nul");
    fs::write(root.join("f"), "a\0b").unwrap();
    let edit = json!({"path": "f", "old_string": "a", "new_string": "z"});
    for (out, prompt) in [
        write(&root, "f", "new", "y\n"),
        manual(&root, "edit_file", edit.clone(), "y\n"),
    ] {
        assert!(out.starts_with("error:") && out.contains("NUL"), "{out}");
        assert!(!prompt.contains("[y/N]"), "{prompt}");
    }
    let out = auto(&root, "edit_file", edit);
    assert!(out.starts_with("error:") && out.contains("NUL"), "{out}");
    assert_eq!(read(&root, "f"), "a\0b");
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn blank_padding_is_made_visible_without_changing_what_is_written() {
    let root = workspace("diff-pad");
    let pad = " ".repeat(100);
    let content = format!(
        "x{pad}- fake\n{}y\n\t \t \t \tz\n        indented\n",
        "\t".repeat(30)
    );
    let (_, prompt) = write(&root, "f", &content, "y\n");
    assert!(prompt.contains("+ x[100 spaces]- fake\n"), "{prompt}");
    assert!(prompt.contains("+ [30 tabs]y\n"), "{prompt}");
    assert!(prompt.contains("+ [3 spaces, 4 tabs]z\n"), "{prompt}");
    assert!(prompt.contains("+         indented\n"), "{prompt}");
    assert_eq!(read(&root, "f"), content);
    let path = format!("p{pad}allow");
    let (_, prompt) = write(&root, &path, "x", "n\n");
    assert!(prompt.contains("\"p[100 spaces]allow\""), "{prompt}");
    assert!(!prompt.contains(&pad), "{prompt}");
    let command = json!({"command": format!("echo{pad}hi")});
    let (_, prompt) = manual(&root, "shell", command, "n\n");
    assert!(prompt.contains("echo[100 spaces]hi"), "{prompt}");
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn lines_that_look_the_same_but_differ_are_called_out() {
    let root = workspace("diff-alike");
    let note = "look the same but differ";
    for (old, new) in [("a\r\nold\n", "a\\x0d\nnew\n"), ("one\na \n", "two\na\n")] {
        fs::write(root.join("f"), old).unwrap();
        let (_, prompt) = write(&root, "f", new, "n\n");
        let at = prompt.find(note).unwrap_or_else(|| panic!("{prompt}"));
        assert!(at > prompt.find("  + ").unwrap(), "{prompt}");
        assert!(at < prompt.find("allow write_file").unwrap(), "{prompt}");
    }
    // A final-newline change already has its own marker.
    for (old, new) in [("a", "a\nb\n"), ("a\n", "a")] {
        fs::write(root.join("f"), old).unwrap();
        let (_, prompt) = write(&root, "f", new, "n\n");
        assert!(!prompt.contains(note), "{old:?} -> {new:?}: {prompt}");
    }
    fs::write(root.join("f"), "a\nb\n").unwrap();
    let (_, prompt) = write(&root, "f", "c\na\n", "n\n");
    assert!(!prompt.contains(note), "a moved line is not a look-alike");
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn auto_edit_has_no_size_cap_while_read_file_keeps_it() {
    let root = workspace("diff-autobig");
    fs::write(root.join("big"), "x\n".repeat(READ_CAP) + "tail").unwrap();
    let args = json!({"path": "big", "old_string": "tail", "new_string": "end"});
    assert_eq!(auto(&root, "edit_file", args), "edited 1 occurrence");
    assert!(read(&root, "big").ends_with("x\nend"));
    let out = auto(&root, "read_file", json!({"path": "big"}));
    assert!(out.contains("too large"), "{out}");
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn a_cancel_during_the_recheck_reports_cancelled_not_changed() {
    let root = workspace("diff-recheck");
    fs::write(root.join("f"), "old").unwrap();
    let old = Some("old".to_owned());
    let cancel = CancelFlag::new();
    let recheck = |cancel: &CancelFlag| recheck(&root, &[], "f", &root.join("f"), &old, cancel);
    assert_eq!(recheck(&cancel), Ok(()));
    fs::write(root.join("f"), "theirs").unwrap();
    assert!(recheck(&cancel)
        .unwrap_err()
        .contains("changed since approval"));
    // The re-read fails because of the Ctrl+C, which must not read as a changed file.
    cancel.cancel();
    assert_eq!(recheck(&cancel), Err("cancelled".to_owned()));
    let _ = fs::remove_dir_all(&root);
}
