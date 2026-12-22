//! Tests for what may answer a question, and for how the question looks.

use std::cell::RefCell;
use std::rc::Rc;

use super::*;
use crate::tools::typeahead::AnswerInput;

type Log = Rc<RefCell<String>>;

/// `waiting` was typed before the question, `answer` after it. Reads and discards are logged
/// between the prompt text, so their order can be checked.
struct Typed {
    waiting: Vec<u8>,
    answer: Vec<u8>,
    broken: bool,
    log: Log,
}

impl std::io::Read for Typed {
    fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
        unreachable!("answers are read by line")
    }
}

impl std::io::BufRead for Typed {
    fn fill_buf(&mut self) -> std::io::Result<&[u8]> {
        self.log.borrow_mut().push_str("<read>");
        Ok(if self.waiting.is_empty() {
            &self.answer
        } else {
            &self.waiting
        })
    }
    fn consume(&mut self, amount: usize) {
        if self.waiting.is_empty() {
            self.answer.drain(..amount);
        } else {
            self.waiting.drain(..amount);
        }
    }
}

impl AnswerInput for Typed {
    fn discard_pending(&mut self) -> std::io::Result<bool> {
        self.log.borrow_mut().push_str("<discard>");
        if self.broken {
            return Err(std::io::Error::other("not a console"));
        }
        let dropped = !self.waiting.is_empty();
        self.waiting.clear();
        Ok(dropped)
    }
}

struct Screen(Log);

impl std::io::Write for Screen {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.borrow_mut().push_str(&String::from_utf8_lossy(buf));
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Runs one call in manual mode; returns the result and the screen with input events.
fn session(
    root: &Path,
    (waiting, answer, broken): (&str, &str, bool),
    name: &str,
    args: serde_json::Value,
) -> (String, String) {
    let log = Log::default();
    let mut reader = Typed {
        waiting: waiting.into(),
        answer: answer.into(),
        broken,
        log: log.clone(),
    };
    let mut prompt = Screen(log.clone());
    let mut ctx = ToolCtx {
        root,
        mode: WorkMode::Manual,
        stdin_tty: true,
        reader: &mut reader,
        prompt: &mut prompt,
        shell_timeout: Duration::from_secs(20),
        cancel: &CancelFlag::new(),
        protected: &[],
    };
    let call = ToolCall {
        id: "c".into(),
        name: name.into(),
        arguments: args.to_string(),
    };
    let out = execute(&mut ctx, &call).unwrap();
    let screen = log.borrow().clone();
    (out, screen)
}

fn calls() -> [(&'static str, serde_json::Value); 2] {
    [
        ("shell", json!({"command": "echo x> made"})),
        ("write_file", json!({"path": "made", "content": "body"})),
    ]
}

const NOTICE: &str = "typed before this question was discarded";

#[test]
fn input_typed_before_the_question_never_answers_it() {
    let root = workspace("ta-early");
    for (name, args) in calls() {
        let (out, screen) = session(&root, ("y\n", "n\n", false), name, args);
        assert!(out.starts_with("error: user denied"), "{name}: {out}");
        assert!(!root.join("made").exists(), "{name} ran on a stale `y`");
        let discard = screen.find("<discard>").expect("discarded");
        let notice = screen.find(NOTICE).unwrap_or_else(|| panic!("{screen}"));
        let question = screen.find("[y/N]").unwrap();
        assert!(discard < notice && notice < question, "{screen}");
        assert!(screen.find("<read>").unwrap() > question, "{screen}");
    }
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn input_is_discarded_after_the_change_is_shown() {
    let root = workspace("ta-order");
    let (_, screen) = session(
        &root,
        ("", "n\n", false),
        "write_file",
        calls()[1].1.clone(),
    );
    let discard = screen.find("<discard>").expect("discarded");
    assert!(screen.find("+ body").unwrap() < discard, "{screen}");
    assert!(discard < screen.find("[y/N]").unwrap(), "{screen}");
    assert!(!screen.contains(NOTICE), "nothing was dropped: {screen}");
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn an_answer_typed_after_the_question_still_works() {
    let root = workspace("ta-late");
    for (name, args) in calls() {
        let (out, _) = session(&root, ("n\n", "y\n", false), name, args);
        assert!(!out.starts_with("error:"), "{name}: {out}");
        assert!(root.join("made").exists(), "{name}");
        fs::remove_file(root.join("made")).unwrap();
    }
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn input_that_cannot_be_discarded_denies_without_reading() {
    let root = workspace("ta-broken");
    for (name, args) in calls() {
        let (out, screen) = session(&root, ("", "y\n", true), name, args);
        assert!(out.contains("cannot discard earlier input"), "{out}");
        assert!(!screen.contains("<read>"), "{screen}");
        assert!(!screen.contains("[y/N]"), "{screen}");
        assert!(screen.contains("cannot discard earlier input"), "{screen}");
        assert!(!root.join("made").exists());
    }
    let _ = fs::remove_dir_all(&root);
}

/// Git Bash (mintty) reports a terminal but hands over a pipe, which cannot be flushed.
#[cfg(windows)]
#[test]
fn a_handle_that_is_not_a_console_cannot_be_flushed() {
    use std::os::windows::io::AsRawHandle;
    let (reader, _writer) = std::io::pipe().unwrap();
    assert!(crate::tools::typeahead::flush_console(reader.as_raw_handle()).is_err());
}

#[test]
fn every_prompt_starts_on_its_own_line() {
    let root = workspace("ta-newline");
    fs::write(root.join("bin"), [0xff]).unwrap();
    for (name, args) in [
        ("shell", json!({"command": "rm -rf x"})),
        ("write_file", json!({"path": "n", "content": "x"})),
        ("write_file", json!({"path": "bin", "content": "x"})),
    ] {
        let (_, screen) = session(&root, ("", "n\n", false), name, args);
        assert!(screen.starts_with("\x1b[0m\n"), "{name}: {screen:?}");
    }
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn a_multi_line_command_is_named_again_at_the_question() {
    let root = workspace("ta-lines");
    let ask = |command: String| {
        let args = json!({ "command": command });
        session(&root, ("", "n\n", false), "shell", args).1
    };
    let screen = ask(format!("evil{}", "\n".repeat(200)));
    assert!(
        screen.contains("allow shell (200 lines) [y/N] "),
        "{screen}"
    );
    let screen = ask(format!("evil{}echo", "\n".repeat(50)));
    assert!(screen.contains("allow shell (51 lines) [y/N] "), "{screen}");
    // Counted from the whole command, not the part that fits.
    let screen = ask(format!("{}{}", "a".repeat(2500), "\nb".repeat(3)));
    assert!(screen.contains("allow shell (4 lines) "), "{screen}");
    let screen = ask("echo one".into());
    assert!(!screen.contains("lines"), "{screen}");
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn a_tab_against_spaces_is_called_out() {
    let root = workspace("ta-tabs");
    let note = "look the same but differ";
    for (old, new, alike) in [
        ("\tx\n", "    x\n", true),
        ("    x\n", "\tx\n", true),
        ("ab\tx\n", "ab  x\n", true),
        ("\tx\n", "        x\n", false),
    ] {
        fs::write(root.join("f"), old).unwrap();
        let args = json!({"path": "f", "content": new});
        let (_, screen) = session(&root, ("", "n\n", false), "write_file", args);
        assert_eq!(screen.contains(note), alike, "{old:?} -> {new:?}: {screen}");
    }
    let _ = fs::remove_dir_all(&root);
}
