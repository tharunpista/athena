//! Throws away input typed before an approval question is on screen, so it cannot answer it.

use std::io::{self, BufRead, BufReader, IsTerminal, Read, Stdin};

/// Where approval answers are read from.
pub trait AnswerInput: BufRead {
    /// Discards whatever is already waiting. `true` if something the user typed was dropped; an
    /// error means it could not be discarded, and nothing may be approved.
    fn discard_pending(&mut self) -> io::Result<bool>;
}

/// `athena exec`. Its own `BufReader`, because the one inside `Stdin` cannot be inspected.
impl AnswerInput for BufReader<Stdin> {
    fn discard_pending(&mut self) -> io::Result<bool> {
        let buffered = drop_buffered(self);
        Ok(discard_terminal()? || buffered)
    }
}

/// Scripted answers in tests are all "typed" after their question.
#[cfg(test)]
impl<T: AsRef<[u8]>> AnswerInput for io::Cursor<T> {
    fn discard_pending(&mut self) -> io::Result<bool> {
        Ok(false)
    }
}

/// Drops the lines a `BufReader` has already taken from the operating system.
pub fn drop_buffered<R: Read>(reader: &mut BufReader<R>) -> bool {
    let waiting = reader.buffer().len();
    reader.consume(waiting);
    waiting > 0
}

/// Empties the terminal's input queue. Does nothing when stdin is not a terminal, so piped input
/// is never thrown away.
pub fn discard_terminal() -> io::Result<bool> {
    let stdin = io::stdin();
    if !stdin.is_terminal() {
        return Ok(false);
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        flush_console(stdin.as_raw_handle())
    }
    #[cfg(unix)]
    {
        use rustix::termios::{tcflush, QueueSelector};
        let waiting = rustix::io::ioctl_fionread(&stdin)? > 0;
        tcflush(&stdin, QueueSelector::IFlush)?;
        Ok(waiting)
    }
}

/// Flushes a console input buffer. `true` if it held a key that types something: the release of
/// the previous Enter is usually still queued and is not one. Fails for a pipe (Git Bash).
#[cfg(windows)]
#[allow(unsafe_code)]
pub(super) fn flush_console(handle: windows_sys::Win32::Foundation::HANDLE) -> io::Result<bool> {
    use windows_sys::Win32::System::Console::{
        FlushConsoleInputBuffer, GetNumberOfConsoleInputEvents, PeekConsoleInputW, INPUT_RECORD,
        KEY_EVENT,
    };
    let checked = |ok: i32| match ok {
        0 => Err(io::Error::last_os_error()),
        _ => Ok(()),
    };
    let mut count = 0;
    // SAFETY: `count` outlives the call; a bad handle is reported through the return value.
    checked(unsafe { GetNumberOfConsoleInputEvents(handle, &mut count) })?;
    let mut typed = false;
    if count > 0 {
        // SAFETY: INPUT_RECORD is plain data, so all zeroes is a valid value.
        let mut records: Vec<INPUT_RECORD> = vec![unsafe { std::mem::zeroed() }; count as usize];
        let mut read = 0;
        // SAFETY: `records` has room for the `count` entries the call may write.
        checked(unsafe { PeekConsoleInputW(handle, records.as_mut_ptr(), count, &mut read) })?;
        typed = records.iter().take(read as usize).any(|record| {
            record.EventType == KEY_EVENT as u16 && {
                // SAFETY: `EventType` says which union member was written.
                let key = unsafe { record.Event.KeyEvent };
                // SAFETY: both members of `uChar` are plain integers.
                key.bKeyDown != 0 && unsafe { key.uChar.UnicodeChar } != 0
            }
        });
    }
    // SAFETY: only a handle is passed.
    checked(unsafe { FlushConsoleInputBuffer(handle) })?;
    Ok(typed)
}
