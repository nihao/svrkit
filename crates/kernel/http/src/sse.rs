//! Zero-I/O WHATWG Server-Sent Events (SSE) wire protocol encoding and incremental byte-stream
//! decoding.
//!
//! This module is 100% synchronous, zero-Tokio, zero-Axum, and zero-`bytes`, serving as the single
//! source of truth for SSE wire formatting and parsing across `svrkit-axum`, `svrkit-testing`, and
//! `svrkit-llm`.

use serde::Serialize;

/// Default upper bound on buffered bytes for a single SSE event (`1 MiB`).
pub const DEFAULT_MAX_SSE_EVENT_BYTES: usize = 1024 * 1024;

/// Server-Sent Event frame with optional `id`, `event`, `retry_ms`, and `data` payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SseFrame {
    pub id: Option<String>,
    pub event: Option<String>,
    pub data: String,
    pub retry_ms: Option<u64>,
}

impl SseFrame {
    /// Creates a data-only SSE frame.
    #[must_use]
    pub fn data(data: impl Into<String>) -> Self {
        Self {
            id: None,
            event: None,
            data: data.into(),
            retry_ms: None,
        }
    }

    /// Creates a named-event SSE frame.
    #[must_use]
    pub fn event(event: impl Into<String>, data: impl Into<String>) -> Self {
        Self {
            id: None,
            event: Some(event.into()),
            data: data.into(),
            retry_ms: None,
        }
    }

    /// Creates a JSON-encoded SSE frame with an optional `event` name.
    pub fn json<T: Serialize>(event: Option<&str>, payload: &T) -> Result<Self, serde_json::Error> {
        let data = serde_json::to_string(payload)?;
        Ok(Self {
            id: None,
            event: event.map(str::to_owned),
            data,
            retry_ms: None,
        })
    }

    /// Attaches an `id:` field to this frame.
    #[must_use]
    pub fn with_id(mut self, id: impl Into<String>) -> Self {
        self.id = Some(id.into());
        self
    }

    /// Attaches an `event:` field to this frame.
    #[must_use]
    pub fn with_event(mut self, event: impl Into<String>) -> Self {
        self.event = Some(event.into());
        self
    }

    /// Attaches a `retry:` millisecond hint to this frame.
    #[must_use]
    pub const fn with_retry_ms(mut self, retry_ms: u64) -> Self {
        self.retry_ms = Some(retry_ms);
        self
    }

    /// Encodes this frame into a WHATWG Server-Sent Events wire string (`\n\n`-terminated).
    ///
    /// Strips `\r`, `\n`, and `\0` from `id` and `event` to prevent frame injection, and prefixes
    /// every line of `data` (splitting on `\r\n`, `\n`, and `\r`) with `data: `.
    #[must_use]
    pub fn encode_string(&self) -> String {
        use core::fmt::Write as _;

        let mut out = String::with_capacity(self.data.len().saturating_add(32));
        if let Some(id) = &self.id {
            out.push_str("id: ");
            push_sanitized_single_line(&mut out, id);
            out.push('\n');
        }
        if let Some(event) = &self.event {
            out.push_str("event: ");
            push_sanitized_single_line(&mut out, event);
            out.push('\n');
        }
        if let Some(retry_ms) = self.retry_ms {
            let _ = writeln!(&mut out, "retry: {retry_ms}");
        }

        if self.data.is_empty() {
            out.push_str("data: \n");
        } else if !self.data.contains('\r') {
            for line in self.data.split('\n') {
                out.push_str("data: ");
                out.push_str(line);
                out.push('\n');
            }
        } else {
            let normalized = self.data.replace("\r\n", "\n");
            for line in normalized.split(['\n', '\r']) {
                out.push_str("data: ");
                out.push_str(line);
                out.push('\n');
            }
        }
        out.push('\n');
        out
    }

    /// Encodes this frame into WHATWG Server-Sent Events UTF-8 wire bytes (`\n\n`-terminated).
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        self.encode_string().into_bytes()
    }
}

/// Formats an SSE `: <comment>\n\n` keep-alive frame string, stripping `\r`, `\n`, and `\0` to
/// prevent frame injection.
#[must_use]
pub fn format_sse_comment(comment: &str) -> String {
    let mut out = String::with_capacity(comment.len().saturating_add(4));
    out.push_str(": ");
    push_sanitized_single_line(&mut out, comment);
    out.push_str("\n\n");
    out
}

/// Encodes an SSE `: <comment>\n\n` keep-alive frame into UTF-8 wire bytes.
#[must_use]
pub fn encode_sse_comment(comment: &str) -> Vec<u8> {
    format_sse_comment(comment).into_bytes()
}

fn push_sanitized_single_line(out: &mut String, value: &str) {
    for ch in value.chars() {
        if ch != '\r' && ch != '\n' && ch != '\0' {
            out.push(ch);
        }
    }
}

/// A parsed SSE stream item: either a dispatched [`SseFrame`] or a `: comment` line (such as a
/// keep-alive heartbeat).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SseItem {
    Frame(SseFrame),
    Comment(String),
}

/// Errors returned by [`SseDecoder`], [`parse_sse_items`], and [`parse_sse_frames`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SseDecodeError {
    #[error("SSE event exceeded maximum buffered size of {max_bytes} bytes")]
    EventTooLarge { max_bytes: usize },
    #[error("SSE stream is not valid UTF-8: {0}")]
    InvalidUtf8(#[from] std::str::Utf8Error),
}

/// Incremental, zero-I/O WHATWG Server-Sent Events (`text/event-stream`) byte-stream decoder.
///
/// Correctly handles:
/// - arbitrary byte chunk splits (including split multi-byte UTF-8 sequences and split `\r\n`),
/// - LF (`\n`), CRLF (`\r\n`), and bare CR (`\r`) line endings,
/// - optional leading UTF-8 BOM (`\u{FEFF}`),
/// - multi-line `data:` fields joined with `\n`,
/// - `event:`, `id:` (ignoring values containing `\0`), `retry:`, and `: comment` keep-alives,
/// - bounded per-event memory (`DEFAULT_MAX_SSE_EVENT_BYTES` = 1 MiB) to guard against DoS.
#[derive(Debug, Clone)]
pub struct SseDecoder {
    max_event_bytes: usize,
    line_buf: Vec<u8>,
    event_bytes: usize,
    pending_cr: bool,
    seen_first_line: bool,
    id: Option<String>,
    event: Option<String>,
    data_lines: Vec<String>,
    retry_ms: Option<u64>,
}

impl Default for SseDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl SseDecoder {
    /// Creates a decoder enforcing [`DEFAULT_MAX_SSE_EVENT_BYTES`] (`1 MiB`).
    #[must_use]
    pub const fn new() -> Self {
        Self::with_max_event_bytes(DEFAULT_MAX_SSE_EVENT_BYTES)
    }

    /// Creates a decoder enforcing a custom maximum buffered byte count per SSE event.
    #[must_use]
    pub const fn with_max_event_bytes(max_event_bytes: usize) -> Self {
        Self {
            max_event_bytes,
            line_buf: Vec::new(),
            event_bytes: 0,
            pending_cr: false,
            seen_first_line: false,
            id: None,
            event: None,
            data_lines: Vec::new(),
            retry_ms: None,
        }
    }

    /// Creates a decoder without a per-event byte bound (`usize::MAX`).
    ///
    /// Use only when the caller enforces an outer cumulative byte bound on the stream.
    #[must_use]
    pub const fn unbounded() -> Self {
        Self::with_max_event_bytes(usize::MAX)
    }

    /// Returns the configured per-event maximum buffered byte bound.
    #[must_use]
    pub const fn max_event_bytes(&self) -> usize {
        self.max_event_bytes
    }

    /// Feeds raw bytes from the next chunk and returns all newly completed [`SseItem`]s.
    pub fn push_bytes(&mut self, chunk: &[u8]) -> Result<Vec<SseItem>, SseDecodeError> {
        let mut items = Vec::new();
        for &byte in chunk {
            if self.pending_cr {
                self.pending_cr = false;
                if byte == b'\n' {
                    continue;
                }
            }

            match byte {
                b'\r' => {
                    self.pending_cr = true;
                    self.process_completed_line(&mut items)?;
                }
                b'\n' => {
                    self.process_completed_line(&mut items)?;
                }
                other => {
                    let buffered = self.event_bytes.saturating_add(self.line_buf.len());
                    if self.max_event_bytes != usize::MAX && buffered >= self.max_event_bytes {
                        return Err(SseDecodeError::EventTooLarge {
                            max_bytes: self.max_event_bytes,
                        });
                    }
                    self.line_buf.push(other);
                }
            }
        }
        Ok(items)
    }

    /// Signals EOF per strict WHATWG SSE semantics.
    ///
    /// Validates UTF-8 of any trailing unterminated bytes so corrupt streams surface
    /// [`SseDecodeError::InvalidUtf8`], but does **not** dispatch an unterminated event block
    /// lacking a trailing blank line.
    pub fn finish(&mut self) -> Result<Vec<SseItem>, SseDecodeError> {
        self.pending_cr = false;
        if !self.line_buf.is_empty() {
            let raw = std::mem::take(&mut self.line_buf);
            let _ = std::str::from_utf8(&raw)?;
        }
        self.reset_pending_event();
        Ok(Vec::new())
    }

    /// Signals EOF while flushing any trailing unterminated line and pending `data:` event block.
    ///
    /// Useful for upstream SSE streams (such as some LLM APIs) that close the HTTP body right
    /// after the final `data:` line without a trailing blank line.
    pub fn finish_flushing_trailing(&mut self) -> Result<Vec<SseItem>, SseDecodeError> {
        self.pending_cr = false;
        let mut items = Vec::new();
        if !self.line_buf.is_empty() {
            self.process_completed_line(&mut items)?;
        }
        self.dispatch_if_ready(&mut items);
        Ok(items)
    }

    fn process_completed_line(&mut self, items: &mut Vec<SseItem>) -> Result<(), SseDecodeError> {
        let raw_line = std::mem::take(&mut self.line_buf);
        let result = self.process_line_bytes(&raw_line, items);
        let mut reused = raw_line;
        reused.clear();
        self.line_buf = reused;
        result
    }

    fn process_line_bytes(
        &mut self,
        raw_line: &[u8],
        items: &mut Vec<SseItem>,
    ) -> Result<(), SseDecodeError> {
        let mut line = std::str::from_utf8(raw_line)?;
        if !self.seen_first_line {
            self.seen_first_line = true;
            if let Some(stripped) = line.strip_prefix('\u{feff}') {
                line = stripped;
            }
        }

        if line.is_empty() {
            self.dispatch_if_ready(items);
            return Ok(());
        }

        if let Some(comment) = line.strip_prefix(':') {
            let trimmed = comment.strip_prefix(' ').unwrap_or(comment);
            items.push(SseItem::Comment(trimmed.to_owned()));
            return Ok(());
        }

        let (field, raw_value) = match line.split_once(':') {
            Some((k, v)) => (k, v.strip_prefix(' ').unwrap_or(v)),
            None => (line, ""),
        };

        match field {
            "data" => {
                let extra =
                    usize::from(!self.data_lines.is_empty()).saturating_add(raw_value.len());
                self.charge_event_bytes(extra)?;
                self.data_lines.push(raw_value.to_owned());
            }
            "event" => {
                let prev_len = self.event.as_ref().map_or(0, String::len);
                let next_len = raw_value.len();
                self.adjust_metadata_bytes(prev_len, next_len)?;
                self.event = (!raw_value.is_empty()).then(|| raw_value.to_owned());
            }
            "id" => {
                if !raw_value.contains('\0') {
                    let prev_len = self.id.as_ref().map_or(0, String::len);
                    let next_len = raw_value.len();
                    self.adjust_metadata_bytes(prev_len, next_len)?;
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

        Ok(())
    }

    fn charge_event_bytes(&mut self, extra: usize) -> Result<(), SseDecodeError> {
        let next = self.event_bytes.saturating_add(extra);
        if self.max_event_bytes != usize::MAX && next > self.max_event_bytes {
            return Err(SseDecodeError::EventTooLarge {
                max_bytes: self.max_event_bytes,
            });
        }
        self.event_bytes = next;
        Ok(())
    }

    fn adjust_metadata_bytes(&mut self, prev: usize, next: usize) -> Result<(), SseDecodeError> {
        let updated = self.event_bytes.saturating_sub(prev).saturating_add(next);
        if self.max_event_bytes != usize::MAX && updated > self.max_event_bytes {
            return Err(SseDecodeError::EventTooLarge {
                max_bytes: self.max_event_bytes,
            });
        }
        self.event_bytes = updated;
        Ok(())
    }

    fn dispatch_if_ready(&mut self, items: &mut Vec<SseItem>) {
        if self.data_lines.is_empty() {
            self.reset_pending_event();
            return;
        }
        let data = self.data_lines.join("\n");
        let frame = SseFrame {
            id: self.id.take(),
            event: self.event.take(),
            data,
            retry_ms: self.retry_ms.take(),
        };
        self.data_lines.clear();
        self.event_bytes = 0;
        items.push(SseItem::Frame(frame));
    }

    fn reset_pending_event(&mut self) {
        self.id = None;
        self.event = None;
        self.data_lines.clear();
        self.retry_ms = None;
        self.event_bytes = 0;
    }
}

/// Parses all [`SseItem`]s (dispatched event frames and `: comment` lines) from raw SSE bytes
/// using [`DEFAULT_MAX_SSE_EVENT_BYTES`].
pub fn parse_sse_items(bytes: &[u8]) -> Result<Vec<SseItem>, SseDecodeError> {
    let mut decoder = SseDecoder::new();
    let mut items = decoder.push_bytes(bytes)?;
    items.extend(decoder.finish()?);
    Ok(items)
}

/// Parses all dispatched [`SseFrame`]s (skipping comment-only heartbeat lines) from raw SSE bytes
/// using [`DEFAULT_MAX_SSE_EVENT_BYTES`].
pub fn parse_sse_frames(bytes: &[u8]) -> Result<Vec<SseFrame>, SseDecodeError> {
    let items = parse_sse_items(bytes)?;
    Ok(items
        .into_iter()
        .filter_map(|item| match item {
            SseItem::Frame(frame) => Some(frame),
            SseItem::Comment(_) => None,
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_and_comment_encoding_sanitizes_control_chars_and_splits_multiline_data() {
        let frame = SseFrame::event("msg\r\n\0injected", "line1\nline2\r\nline3\rline4")
            .with_id("42\nbad\0id")
            .with_retry_ms(3000);
        assert_eq!(
            frame.encode_string(),
            "id: 42badid\nevent: msginjected\nretry: 3000\ndata: line1\ndata: line2\ndata: line3\ndata: line4\n\n"
        );
        assert_eq!(frame.encode(), frame.encode_string().as_bytes());

        let empty_data = SseFrame::data("").with_event("ping");
        assert_eq!(empty_data.encode_string(), "event: ping\ndata: \n\n");

        let json_frame = SseFrame::json(Some("delta"), &serde_json::json!({"n": 1}))
            .expect("json frame")
            .with_retry_ms(500);
        assert_eq!(
            json_frame.encode_string(),
            "event: delta\nretry: 500\ndata: {\"n\":1}\n\n"
        );

        assert_eq!(
            encode_sse_comment("keep\r\n\0alive"),
            b": keepalive\n\n".to_vec()
        );
    }

    #[test]
    fn decoder_handles_1_byte_splits_utf8_bom_crlf_bare_cr_comments_and_metadata() {
        let wire = concat!(
            "\u{feff}",
            ": keep-alive\r\n",
            "id: 7\r\n",
            "event: greet\r\n",
            "retry: 1500\r\n",
            "data: 你好🚀\r",
            "data:  second\r\n",
            "\r\n",
            "id: bad\0ignored\n",
            "retry: not-a-number\n",
            "data\n",
            "\n",
            ":trailing-no-space\r",
            "data: bare-cr-frame\r\r",
        );

        let mut decoder = SseDecoder::new();
        let mut items = Vec::new();
        for b in wire.as_bytes() {
            items.extend(decoder.push_bytes(&[*b]).expect("1-byte chunk decode"));
        }
        items.extend(decoder.finish().expect("finish"));

        assert_eq!(
            items,
            vec![
                SseItem::Comment("keep-alive".to_owned()),
                SseItem::Frame(
                    SseFrame::event("greet", "你好🚀\n second")
                        .with_id("7")
                        .with_retry_ms(1500),
                ),
                SseItem::Frame(SseFrame::data("")),
                SseItem::Comment("trailing-no-space".to_owned()),
                SseItem::Frame(SseFrame::data("bare-cr-frame")),
            ]
        );
    }

    #[test]
    fn batch_helpers_round_trip_frames_and_filter_comments() {
        let mut raw = encode_sse_comment("hb");
        raw.extend_from_slice(
            &SseFrame::event("update", "a\nb")
                .with_id("9")
                .with_retry_ms(250)
                .encode(),
        );
        raw.extend_from_slice(&SseFrame::data("plain").encode());

        let items = parse_sse_items(&raw).expect("parse items");
        assert_eq!(items.len(), 3);
        assert_eq!(items.first(), Some(&SseItem::Comment("hb".to_owned())));

        let frames = parse_sse_frames(&raw).expect("parse frames");
        assert_eq!(
            frames,
            vec![
                SseFrame::event("update", "a\nb")
                    .with_id("9")
                    .with_retry_ms(250),
                SseFrame::data("plain"),
            ]
        );
    }

    #[test]
    fn decoder_enforces_event_size_bounds_utf8_and_strict_vs_flushing_eof() {
        // 1. Single oversized line without newline triggers EventTooLarge immediately.
        let mut bounded_line = SseDecoder::with_max_event_bytes(16);
        assert_eq!(
            bounded_line.push_bytes(b"data: 0123456789abcdef0123\n"),
            Err(SseDecodeError::EventTooLarge { max_bytes: 16 })
        );

        // 2. Accumulated multi-line data without blank line triggers EventTooLarge.
        let mut bounded_multi = SseDecoder::with_max_event_bytes(12);
        assert!(bounded_multi.push_bytes(b"data: 12345\n").is_ok());
        assert_eq!(
            bounded_multi.push_bytes(b"data: 67890\n"),
            Err(SseDecodeError::EventTooLarge { max_bytes: 12 })
        );

        // 3. Invalid UTF-8 surfaces InvalidUtf8 on complete line AND on trailing EOF bytes.
        let mut bad_line = SseDecoder::new();
        assert!(matches!(
            bad_line.push_bytes(b"data: \xff\xfe\n"),
            Err(SseDecodeError::InvalidUtf8(_))
        ));

        let mut bad_eof = SseDecoder::new();
        assert!(bad_eof.push_bytes(b"data: \xff\xfe").is_ok());
        assert!(matches!(
            bad_eof.finish(),
            Err(SseDecodeError::InvalidUtf8(_))
        ));

        // 4. Strict finish() drops unterminated block; finish_flushing_trailing() dispatches it.
        let mut strict = SseDecoder::new();
        assert!(
            strict
                .push_bytes(b"data: eof-only")
                .expect("push")
                .is_empty()
        );
        assert!(strict.finish().expect("finish").is_empty());

        let mut flushing = SseDecoder::new();
        assert!(
            flushing
                .push_bytes(b"data: eof-only")
                .expect("push")
                .is_empty()
        );
        assert_eq!(
            flushing.finish_flushing_trailing().expect("flush"),
            vec![SseItem::Frame(SseFrame::data("eof-only"))]
        );
    }
}
