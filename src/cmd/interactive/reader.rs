//! Stdin through a reader thread, so a blocked read can be abandoned when Ctrl+C is pressed.

use std::io::{self, BufRead, BufReader, Read};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender};
use std::time::Duration;

use crate::cancel::CancelFlag;
use crate::tools::typeahead::{self, AnswerInput};

const POLL: Duration = Duration::from_millis(100);

/// What the consumer asks the reader thread for.
pub(super) enum Request {
    Line,
    /// Drop what is already buffered; replies whether there was anything.
    Discard(Sender<bool>),
}

/// Reads one line from `input` for each request on `want` and sends it on `lines`. Ends on EOF,
/// a read error or a closed channel; dropping `lines` is how the consumer sees EOF.
pub(super) fn pump_lines(
    mut input: BufReader<impl Read + Send>,
    want: Receiver<Request>,
    lines: Sender<String>,
) {
    for request in want {
        if let Request::Discard(done) = request {
            let _ = done.send(typeahead::drop_buffered(&mut input));
            continue;
        }
        let mut line = String::new();
        if !matches!(input.read_line(&mut line), Ok(n) if n > 0) || lines.send(line).is_err() {
            break;
        }
    }
}

/// A `BufRead` over the lines `pump_lines` delivers. Nothing is read from stdin until a line is
/// wanted, so a no-echo prompt can use the terminal in between.
pub(super) struct ChannelReader<'a> {
    pub want: Sender<Request>,
    pub lines: Receiver<String>,
    pub cancel: &'a CancelFlag,
    /// Empties the terminal's own input queue; tests replace it.
    pub flush: fn() -> io::Result<bool>,
    buf: Vec<u8>,
    pos: usize,
}

impl<'a> ChannelReader<'a> {
    pub fn new(want: Sender<Request>, lines: Receiver<String>, cancel: &'a CancelFlag) -> Self {
        Self {
            want,
            lines,
            cancel,
            flush: typeahead::discard_terminal,
            buf: Vec::new(),
            pos: 0,
        }
    }
}

impl ChannelReader<'_> {
    /// The next value from the reader thread, `None` once it has ended. Checks the cancel flag
    /// every `POLL` while waiting.
    fn wait<T>(&self, from: &Receiver<T>) -> io::Result<Option<T>> {
        loop {
            match from.recv_timeout(POLL) {
                Ok(value) => return Ok(Some(value)),
                Err(RecvTimeoutError::Disconnected) => return Ok(None),
                Err(RecvTimeoutError::Timeout) if self.cancel.is_cancelled() => {
                    return Err(io::Error::other("cancelled"));
                }
                Err(RecvTimeoutError::Timeout) => {}
            }
        }
    }
}

impl Read for ChannelReader<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let n = self.fill_buf()?.len().min(out.len());
        out[..n].copy_from_slice(&self.buf[self.pos..self.pos + n]);
        self.consume(n);
        Ok(n)
    }
}

impl BufRead for ChannelReader<'_> {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        if self.pos >= self.buf.len() {
            self.buf.clear();
            self.pos = 0;
            if self.want.send(Request::Line).is_ok() {
                // Empty at EOF.
                self.buf = self.wait(&self.lines)?.unwrap_or_default().into_bytes();
            }
        }
        Ok(&self.buf[self.pos..])
    }

    fn consume(&mut self, amt: usize) {
        self.pos += amt;
    }
}

impl AnswerInput for ChannelReader<'_> {
    /// Drops what the reader thread and this side already hold, then the terminal's queue.
    fn discard_pending(&mut self) -> io::Result<bool> {
        let (done, reply) = std::sync::mpsc::channel();
        // A thread that has ended holds nothing.
        let mut dropped =
            self.want.send(Request::Discard(done)).is_ok() && self.wait(&reply)?.unwrap_or(false);
        while self.lines.try_recv().is_ok() {
            dropped = true;
        }
        dropped |= self.pos < self.buf.len();
        self.buf.clear();
        self.pos = 0;
        Ok((self.flush)()? || dropped)
    }
}
