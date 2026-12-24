//! WHATWG Server-Sent Events (SSE) incremental parser supporting multi-line `data:` fields,
//! `id:` / `event:` / `retry:` metadata, comment keep-alives, CRLF/CR/LF line endings, and
//! arbitrary chunk boundaries without splitting UTF-8 characters.

use std::collections::VecDeque;
use std::time::Duration;

pub use svrkit_http::response::SseFrame;

/// A parsed SSE stream item: either a dispatched [`SseFrame`] or a `: comment` line (such as a
/// keep-alive heartbeat).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SseItem {
    Frame(SseFrame),
    Comment(String),
}

/// Error returned when parsing SSE frames from collected response bytes fails.
#[derive(Debug, thiserror::Error)]
pub enum SseParseError {
    #[error("SSE response body is not valid UTF-8: {0}")]
    InvalidUtf8(#[from] std::str::Utf8Error),
}

/// Bounds enforced when incrementally reading SSE frames or items from
/// [`crate::TestStreamResponse`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SseReadLimits {
    /// Maximum number of frames/items to read before returning early (without waiting for EOF).
    pub max_frames: usize,
    /// Maximum raw response bytes to read during this read operation.
    pub max_bytes: usize,
    /// Maximum wall-clock duration allowed for this read operation.
    pub timeout: Duration,
}

impl Default for SseReadLimits {
    fn default() -> Self {
        Self {
            max_frames: 64,
            max_bytes: 1024 * 1024,
            timeout: Duration::from_secs(5),
        }
    }
}

impl SseReadLimits {
    /// Creates explicit [`SseReadLimits`].
    #[must_use]
    pub const fn new(max_frames: usize, max_bytes: usize, timeout: Duration) -> Self {
        Self {
            max_frames,
            max_bytes,
            timeout,
        }
    }

    /// Overrides the maximum number of frames/items to read before returning.
    #[must_use]
    pub const fn with_max_frames(mut self, max_frames: usize) -> Self {
        self.max_frames = max_frames;
        self
    }

    /// Overrides the maximum raw bytes allowed during this read operation.
    #[must_use]
    pub const fn with_max_bytes(mut self, max_bytes: usize) -> Self {
        self.max_bytes = max_bytes;
        self
    }

    /// Overrides the timeout for this read operation.
    #[must_use]
    pub const fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }
}

/// Incremental WHATWG Server-Sent Events parser operating on raw byte chunks.
#[derive(Debug, Default)]
pub(crate) struct SseIncrementalParser {
    buf: Vec<u8>,
    started: bool,
    pending_cr_check: bool,
    id: Option<String>,
    event: Option<String>,
    data_lines: Vec<String>,
    retry_ms: Option<u64>,
    ready: VecDeque<SseItem>,
}

impl SseIncrementalParser {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Feeds raw bytes into the parser, extracting all complete lines and dispatching completed
    /// frames into the internal queue.
    pub(crate) fn push_bytes(&mut self, mut chunk: &[u8]) -> Result<(), std::str::Utf8Error> {
        if chunk.is_empty() {
            return Ok(());
        }

        if self.pending_cr_check {
            self.pending_cr_check = false;
            if chunk[0] == b'\n' {
                // Previous chunk ended with `\r` and this chunk begins with `\n` -> single CRLF.
                chunk = &chunk[1..];
                if chunk.is_empty() {
                    return Ok(());
                }
            }
        }

        if !self.started {
            self.buf.extend_from_slice(chunk);
            if self.buf.len() < 3 && is_bom_prefix(&self.buf) {
                return Ok(());
            }
            self.started = true;
            if self.buf.starts_with(&[0xEF, 0xBB, 0xBF]) {
                self.buf.drain(..3);
            }
        } else {
            self.buf.extend_from_slice(chunk);
        }

        self.drain_lines(false)
    }

    /// Signals EOF on the underlying stream, flushing any trailing line without waiting for more
    /// bytes. Per WHATWG SSE, an unterminated event block without a trailing blank line is not
    /// dispatched.
    pub(crate) fn finish(&mut self) -> Result<(), std::str::Utf8Error> {
        if !self.started {
            self.started = true;
            if self.buf.starts_with(&[0xEF, 0xBB, 0xBF]) {
                self.buf.drain(..3);
            }
        }
        self.pending_cr_check = false;
        self.drain_lines(true)
    }

    pub(crate) fn pop_item(&mut self) -> Option<SseItem> {
        self.ready.pop_front()
    }

    fn drain_lines(&mut self, eof: bool) -> Result<(), std::str::Utf8Error> {
        let mut cursor = 0;
        while cursor < self.buf.len() {
            let remaining = &self.buf[cursor..];
            let Some(rel_pos) = remaining.iter().position(|&b| b == b'\n' || b == b'\r') else {
                break;
            };
            let abs_pos = cursor + rel_pos;
            let delim = self.buf[abs_pos];

            if delim == b'\r' {
                if abs_pos + 1 < self.buf.len() {
                    let line_bytes = &self.buf[cursor..abs_pos];
                    let line = std::str::from_utf8(line_bytes)?.to_owned();
                    let advance = if self.buf[abs_pos + 1] == b'\n' { 2 } else { 1 };
                    cursor = abs_pos + advance;
                    self.process_line(&line);
                } else if eof {
                    let line_bytes = &self.buf[cursor..abs_pos];
                    let line = std::str::from_utf8(line_bytes)?.to_owned();
                    cursor = abs_pos + 1;
                    self.process_line(&line);
                } else {
                    // Trailing `\r` at chunk boundary: process the line now and remember to
                    // consume a leading `\n` from the next chunk if CRLF was split.
                    let line_bytes = &self.buf[cursor..abs_pos];
                    let line = std::str::from_utf8(line_bytes)?.to_owned();
                    cursor = abs_pos + 1;
                    self.pending_cr_check = true;
                    self.process_line(&line);
                }
            } else {
                let line_bytes = &self.buf[cursor..abs_pos];
                let line = std::str::from_utf8(line_bytes)?.to_owned();
                cursor = abs_pos + 1;
                self.process_line(&line);
            }
        }

        if cursor > 0 {
            self.buf.drain(..cursor);
        }

        if eof && !self.buf.is_empty() {
            // Validate UTF-8 of any trailing unterminated bytes so corrupt streams still surface
            // `InvalidUtf8`.
            let _ = std::str::from_utf8(&self.buf)?;
            self.buf.clear();
        }

        Ok(())
    }

    fn process_line(&mut self, line: &str) {
        if line.is_empty() {
            self.dispatch_if_ready();
            return;
        }

        if let Some(comment) = line.strip_prefix(':') {
            let trimmed = comment.strip_prefix(' ').unwrap_or(comment);
            self.ready.push_back(SseItem::Comment(trimmed.to_owned()));
            return;
        }

        let (field, raw_value) = match line.split_once(':') {
            Some((k, v)) => (k, v.strip_prefix(' ').unwrap_or(v)),
            None => (line, ""),
        };

        match field {
            "data" => {
                self.data_lines.push(raw_value.to_owned());
            }
            "event" => {
                self.event = (!raw_value.is_empty()).then(|| raw_value.to_owned());
            }
            "id" => {
                if !raw_value.contains('\0') {
                    self.id = Some(raw_value.to_owned());
                }
            }
            "retry" => {
                if !raw_value.is_empty()
                    && raw_value.bytes().all(|b| b.is_ascii_digit())
                    && let Ok(ms) = raw_value.parse::<u64>()
                {
                    self.retry_ms = Some(ms);
                }
            }
            _ => {}
        }
    }

    fn dispatch_if_ready(&mut self) {
        if self.data_lines.is_empty() {
            self.id = None;
            self.event = None;
            self.retry_ms = None;
            return;
        }
        let data = self.data_lines.join("\n");
        self.data_lines.clear();
        let frame = SseFrame {
            id: self.id.take(),
            event: self.event.take(),
            data,
            retry_ms: self.retry_ms.take(),
        };
        self.ready.push_back(SseItem::Frame(frame));
    }
}

fn is_bom_prefix(bytes: &[u8]) -> bool {
    const BOM: [u8; 3] = [0xEF, 0xBB, 0xBF];
    BOM.starts_with(bytes)
}

/// Parses all [`SseItem`]s (dispatched event frames and comment lines) from raw SSE response bytes.
pub fn parse_sse_items(bytes: &[u8]) -> Result<Vec<SseItem>, SseParseError> {
    let mut parser = SseIncrementalParser::new();
    parser.push_bytes(bytes)?;
    parser.finish()?;
    let mut items = Vec::new();
    while let Some(item) = parser.pop_item() {
        items.push(item);
    }
    Ok(items)
}

/// Parses all dispatched [`SseFrame`]s (skipping comment-only heartbeat lines) from raw SSE
/// response bytes.
pub fn parse_sse_frames(bytes: &[u8]) -> Result<Vec<SseFrame>, SseParseError> {
    let items = parse_sse_items(bytes)?;
    Ok(items
        .into_iter()
        .filter_map(|item| match item {
            SseItem::Frame(frame) => Some(frame),
            SseItem::Comment(_) => None,
        })
        .collect())
}
