//! Running a shell command: spawn, wait with timeout and cancel, kill the whole process tree,
//! and collect (possibly partial) output.

use std::process::{Child, ExitStatus};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

pub(crate) use super::shell::scrub_env;
use super::*;

/// How long to wait for pipes to close after the process exits (a grandchild may hold them).
const PIPE_GRACE: Duration = Duration::from_secs(2);
/// How long to wait for pipes after a kill.
const KILLED_GRACE: Duration = Duration::from_millis(300);
const MIN_WAIT: Duration = Duration::from_millis(50);
/// The most stdout `run_program` keeps: a child that writes more is killed, not truncated.
const PROGRAM_STDOUT_CAP: usize = 1024 * 1024;
/// The most stderr `run_program` keeps; the rest of a noisy stream is read and discarded.
const STDERR_CAP: usize = 16 * 1024;

/// Output read so far from one pipe; `done` fires when the pipe closed.
struct Captured {
    buf: Arc<Mutex<Vec<u8>>>,
    done: mpsc::Receiver<()>,
    /// Set when a byte past the cap was dropped.
    overflowed: Arc<AtomicBool>,
}

impl Captured {
    /// Reads a pipe on its own thread, keeping at most `cap` bytes.
    fn drain(mut pipe: impl Read + Send + 'static, cap: usize) -> Self {
        let buf = Arc::new(Mutex::new(Vec::new()));
        let overflowed = Arc::new(AtomicBool::new(false));
        let (tx, done) = mpsc::channel();
        let (shared, over) = (Arc::clone(&buf), Arc::clone(&overflowed));
        std::thread::spawn(move || {
            let mut chunk = [0u8; 4096];
            while let Ok(n @ 1..) = pipe.read(&mut chunk) {
                let mut kept = shared.lock().unwrap_or_else(PoisonError::into_inner);
                let room = cap.saturating_sub(kept.len());
                kept.extend_from_slice(&chunk[..n.min(room)]);
                if n > room {
                    over.store(true, Ordering::SeqCst);
                }
            }
            let _ = tx.send(());
        });
        Self {
            buf,
            done,
            overflowed,
        }
    }

    fn overflowed(&self) -> bool {
        self.overflowed.load(Ordering::SeqCst)
    }

    /// Text so far, and whether the pipe closed within `wait`.
    fn collect(&self, wait: Duration) -> (String, bool) {
        let complete = self.done.recv_timeout(wait.max(MIN_WAIT)).is_ok();
        let kept = self.buf.lock().unwrap_or_else(PoisonError::into_inner);
        (String::from_utf8_lossy(&kept).into_owned(), complete)
    }
}

enum Stop {
    Cancelled,
    TimedOut,
    Failed(String),
}

/// Kills the process and everything it started. Falls back to killing just the top process.
fn kill_tree(child: &mut Child) {
    let pid = child.id().to_string();
    #[cfg(windows)]
    let mut killer = {
        let mut cmd = Command::new("taskkill");
        cmd.args(["/T", "/F", "/PID", &pid]);
        cmd
    };
    #[cfg(not(windows))]
    let mut killer = {
        let mut cmd = Command::new("kill");
        cmd.args(["-KILL", "--", &format!("-{pid}")]);
        cmd
    };
    let _ = killer.stdout(Stdio::null()).stderr(Stdio::null()).status();
    let _ = child.kill();
    let _ = child.wait();
}

/// Waits for the child; `stop` ending early (cancel, or a caller's own limit) kills the tree.
fn wait_for(
    child: &mut Child,
    timeout: Duration,
    stop: impl Fn() -> bool,
) -> Result<ExitStatus, Stop> {
    let started = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Ok(status),
            Ok(None) if stop() => {
                kill_tree(child);
                return Err(Stop::Cancelled);
            }
            Ok(None) if started.elapsed() >= timeout => {
                kill_tree(child);
                return Err(Stop::TimedOut);
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(20)),
            Err(e) => {
                return Err(Stop::Failed(format!(
                    "cannot wait for command ({:?})",
                    e.kind()
                )))
            }
        }
    }
}

fn spawn(root: &Path, text: &str) -> Result<(Child, Captured, Captured), String> {
    let mut command = shell_command(text);
    scrub_env(&mut command);
    let mut child = command
        .current_dir(plain_dir(root))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("cannot start shell ({:?})", e.kind()))?;
    match (child.stdout.take(), child.stderr.take()) {
        (Some(out), Some(err)) => Ok((
            child,
            Captured::drain(out, OUTPUT_CAP),
            Captured::drain(err, OUTPUT_CAP),
        )),
        _ => {
            kill_tree(&mut child);
            Err("cannot capture shell output".into())
        }
    }
}

/// Both pipes' text, and whether either was still open when `grace` ran out.
fn collect_both(out: &Captured, err: &Captured, grace: Duration) -> (String, bool) {
    let deadline = Instant::now() + grace;
    let left = || deadline.saturating_duration_since(Instant::now());
    let (o, o_done) = out.collect(left());
    let (e, e_done) = err.collect(left());
    (format!("{o}{e}"), !(o_done && e_done))
}

pub(super) fn shell(
    root: &Path,
    protected: &[PathBuf],
    args: &Value,
    timeout: Duration,
    cancel: &CancelFlag,
) -> Result<String, String> {
    let text = arg(args, "command")?;
    if let Some(why) = shell_blocked(text, root, protected, &|n| std::env::var(n).ok()) {
        return Err(why);
    }
    let (mut child, stdout, stderr) = spawn(root, text)?;
    match wait_for(&mut child, timeout, || cancel.is_cancelled()) {
        Ok(status) => {
            let (output, partial) = collect_both(&stdout, &stderr, PIPE_GRACE);
            let code = status.code().map_or("none".to_owned(), |c| c.to_string());
            let note = if partial {
                "\n[output may be partial: a background process kept the pipe open]"
            } else {
                ""
            };
            Ok(format!("exit code: {code}\n{output}{note}"))
        }
        Err(Stop::Cancelled) => Err("cancelled".into()),
        Err(Stop::TimedOut) => {
            let (output, _) = collect_both(&stdout, &stderr, KILLED_GRACE);
            Err(format!(
                "command timed out after {}s; output so far (partial):\n{output}",
                timeout.as_secs_f32()
            ))
        }
        Err(Stop::Failed(message)) => Err(message),
    }
}

/// A program that ran to its end: exit code (none when a signal ended it), its stdout, and its
/// stderr up to `STDERR_CAP` bytes. `stderr_truncated` says the stream
/// was cut short: by the cap, or because the pipe was still open when the grace ran out.
pub(crate) struct Finished {
    pub code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    pub stderr_truncated: bool,
}

/// Why a program did not finish. Carries no output: it is never echoed.
pub(crate) enum Interrupted {
    Cancelled,
    TimedOut,
    /// The child wrote more than the stdout cap; it was killed.
    Overflow,
    Failed,
}

/// Runs `command` directly (never through a shell) with the credential-bearing variables
/// scrubbed, `input` on stdin, and the whole process tree killed on timeout, cancel or more than
/// `PROGRAM_STDOUT_CAP` bytes of stdout. Stderr is kept up to `STDERR_CAP` bytes and the rest is
/// read and dropped, so a noisy child cannot grow memory or block. The caller picks the program
/// and its fixed arguments.
pub(crate) fn run_program(
    mut command: Command,
    input: String,
    timeout: Duration,
    cancel: &CancelFlag,
) -> Result<Finished, Interrupted> {
    scrub_env(&mut command);
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|_| Interrupted::Failed)?;
    let (Some(mut stdin), Some(pipe), Some(err_pipe)) =
        (child.stdin.take(), child.stdout.take(), child.stderr.take())
    else {
        kill_tree(&mut child);
        return Err(Interrupted::Failed);
    };
    // Written on its own thread so a child that never reads cannot stall the timeout.
    std::thread::spawn(move || {
        let _ = stdin.write_all(input.as_bytes());
    });
    let stdout = Captured::drain(pipe, PROGRAM_STDOUT_CAP);
    let stderr = Captured::drain(err_pipe, STDERR_CAP);
    let stop = || cancel.is_cancelled() || stdout.overflowed();
    match wait_for(&mut child, timeout, stop) {
        Ok(status) => {
            // One deadline for both pipes, so two held pipes cost one grace.
            let deadline = Instant::now() + PIPE_GRACE;
            let text = stdout.collect(PIPE_GRACE).0;
            if stdout.overflowed() {
                return Err(Interrupted::Overflow);
            }
            let (errors, complete) =
                stderr.collect(deadline.saturating_duration_since(Instant::now()));
            Ok(Finished {
                code: status.code(),
                stdout: text,
                stderr: errors,
                stderr_truncated: !complete || stderr.overflowed(),
            })
        }
        // `stop` fired without a cancel, so it was the output cap.
        Err(Stop::Cancelled) if !cancel.is_cancelled() => Err(Interrupted::Overflow),
        Err(Stop::Cancelled) => Err(Interrupted::Cancelled),
        Err(Stop::TimedOut) => Err(Interrupted::TimedOut),
        Err(Stop::Failed(_)) => Err(Interrupted::Failed),
    }
}
