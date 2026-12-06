//! Stdin through a reader thread, so a blocked read can be abandoned when Ctrl+C is pressed.

use std::io::{self, BufRead, Read};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender};
use std::time::Duration;

use crate::cancel::CancelFlag;

const POLL: Duration = Duration::from_millis(100);

/// Reads one line from `input` for each request on `want` and sends it on `lines`. Ends on EOF,
/// a read error or a closed channel; dropping `lines` is how the consumer sees EOF.
pub(super) fn pump_lines(
    mut input: impl BufRead + Send,
    want: Receiver<()>,
    lines: Sender<String>,
) {
    for () in want {
        let mut line = String::new();
        if !matches!(input.read_line(&mut line), Ok(n) if n > 0) || lines.send(line).is_err() {
            break;
        }
    }
}

/// A `BufRead` over the lines `pump_lines` delivers. Nothing is read from stdin until a line is
/// wanted, so a no-echo prompt can use the terminal in between.
pub(super) struct ChannelReader<'a> {
    pub want: Sender<()>,
    pub lines: Receiver<String>,
    pub cancel: &'a CancelFlag,
    buf: Vec<u8>,
    pos: usize,
}

impl<'a> ChannelReader<'a> {
    pub fn new(want: Sender<()>, lines: Receiver<String>, cancel: &'a CancelFlag) -> Self {
        Self {
            want,
            lines,
            cancel,
            buf: Vec::new(),
            pos: 0,
        }
    }
}

impl ChannelReader<'_> {
    /// The next line, or empty at EOF. Checks the cancel flag every `POLL` while waiting.
    fn next_line(&self) -> io::Result<String> {
        loop {
            match self.lines.recv_timeout(POLL) {
                Ok(line) => return Ok(line),
                Err(RecvTimeoutError::Disconnected) => return Ok(String::new()),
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
            if self.want.send(()).is_ok() {
                self.buf = self.next_line()?.into_bytes();
            }
        }
        Ok(&self.buf[self.pos..])
    }

    fn consume(&mut self, amt: usize) {
        self.pos += amt;
    }
}
