//! Incremental, zero-I/O Server-Sent Events (`text/event-stream`) `data:` frame decoder.

use crate::chat::ProtocolError;

/// Default upper bound on buffered bytes for a single SSE event (`1 MiB`).
pub const DEFAULT_MAX_SSE_EVENT_BYTES: usize = 1024 * 1024;

/// Decoded Server-Sent Events `data:` frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SseDataFrame {
    /// Joined multi-line `data:` payload for a single SSE event.
    Data(String),
    /// Terminal `[DONE]` sentinel frame.
    Done,
}

/// Incremental, zero-I/O Server-Sent Events `data:` frame decoder.
///
/// Correctly handles:
/// - arbitrary byte chunk splits (including mid-UTF-8 multibyte sequences and split `\r\n`),
/// - LF (`\n`), CRLF (`\r\n`), and bare CR (`\r`) line endings,
/// - optional leading UTF-8 BOM,
/// - multi-line `data:` fields joined by `\n`,
/// - `[DONE]` sentinel frames,
/// - bounded per-event memory to guard against unbounded lines without newlines.
///
/// # Examples
///
/// ```
/// use svrkit_llm::{SseDataDecoder, SseDataFrame, StreamEvent, parse_openai_sse_data};
///
/// let mut dec = SseDataDecoder::new();
/// let mut frames = dec.push_bytes(b"data: {\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\r").unwrap();
/// frames.extend(dec.push_bytes(b"\n\r\ndata: [DONE]\r\n\r\n").unwrap());
/// assert_eq!(frames.len(), 2);
/// assert!(matches!(parse_openai_sse_data(&frames[0]).unwrap(), Some(StreamEvent::Delta(_))));
/// assert_eq!(frames[1], SseDataFrame::Done);
/// ```
#[derive(Debug, Clone)]
pub struct SseDataDecoder {
    max_event_bytes: usize,
    line_buf: Vec<u8>,
    event_data: String,
    has_data_field: bool,
    pending_cr: bool,
    seen_first_line: bool,
}

impl Default for SseDataDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl SseDataDecoder {
    /// Creates a decoder with [`DEFAULT_MAX_SSE_EVENT_BYTES`].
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
            event_data: String::new(),
            has_data_field: false,
            pending_cr: false,
            seen_first_line: false,
        }
    }

    /// Feeds raw bytes from the next network chunk and emits all completed [`SseDataFrame`]s.
    pub fn push_bytes(&mut self, chunk: &[u8]) -> Result<Vec<SseDataFrame>, ProtocolError> {
        let mut frames = Vec::new();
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
                    self.process_completed_line(&mut frames)?;
                }
                b'\n' => {
                    self.process_completed_line(&mut frames)?;
                }
                other => {
                    let buffered = self.event_data.len().saturating_add(self.line_buf.len());
                    if buffered >= self.max_event_bytes {
                        return Err(ProtocolError::SseEventTooLarge {
                            max_bytes: self.max_event_bytes,
                        });
                    }
                    self.line_buf.push(other);
                }
            }
        }
        Ok(frames)
    }

    /// Flushes any trailing unterminated line and pending `data:` payload at stream EOF.
    pub fn finish(&mut self) -> Result<Vec<SseDataFrame>, ProtocolError> {
        self.pending_cr = false;
        let mut frames = Vec::new();
        if !self.line_buf.is_empty() {
            self.process_completed_line(&mut frames)?;
        }
        self.flush_event(&mut frames);
        Ok(frames)
    }

    fn process_completed_line(
        &mut self,
        frames: &mut Vec<SseDataFrame>,
    ) -> Result<(), ProtocolError> {
        let raw_line = std::mem::take(&mut self.line_buf);
        let mut line = std::str::from_utf8(&raw_line).map_err(|_| ProtocolError::InvalidUtf8)?;
        if !self.seen_first_line {
            self.seen_first_line = true;
            if let Some(stripped) = line.strip_prefix('\u{feff}') {
                line = stripped;
            }
        }

        if line.is_empty() {
            self.flush_event(frames);
            return Ok(());
        }

        if line.starts_with(':') {
            return Ok(());
        }

        if let Some(after_colon) = line.strip_prefix("data:") {
            let value = after_colon.strip_prefix(' ').unwrap_or(after_colon);
            let extra = usize::from(self.has_data_field) + value.len();
            if self.event_data.len().saturating_add(extra) > self.max_event_bytes {
                return Err(ProtocolError::SseEventTooLarge {
                    max_bytes: self.max_event_bytes,
                });
            }
            if self.has_data_field {
                self.event_data.push('\n');
            }
            self.event_data.push_str(value);
            self.has_data_field = true;
        } else if line == "data" {
            let extra = usize::from(self.has_data_field);
            if self.event_data.len().saturating_add(extra) > self.max_event_bytes {
                return Err(ProtocolError::SseEventTooLarge {
                    max_bytes: self.max_event_bytes,
                });
            }
            if self.has_data_field {
                self.event_data.push('\n');
            }
            self.has_data_field = true;
        }

        Ok(())
    }

    fn flush_event(&mut self, frames: &mut Vec<SseDataFrame>) {
        if !self.has_data_field {
            return;
        }
        self.has_data_field = false;
        let payload = std::mem::take(&mut self.event_data);
        if payload.trim() == "[DONE]" {
            frames.push(SseDataFrame::Done);
        } else {
            frames.push(SseDataFrame::Data(payload));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sse_decoder_handles_cross_chunk_utf8_crlf_multiline_comments_bom_and_done() {
        let raw = "\u{feff}: keep-alive comment\r\nevent: message\r\ndata: {\"part\": \"你好🚀\"}\r\ndata: {\"line\": 2}\r\n\r\ndata:[DONE]\r\n\r\n";
        let bytes = raw.as_bytes();

        // Feed 1 byte at a time to stress cross-chunk UTF-8 and split CRLF!
        let mut decoder = SseDataDecoder::new();
        let mut all = Vec::new();
        for b in bytes {
            all.extend(decoder.push_bytes(&[*b]).expect("byte decode"));
        }
        all.extend(decoder.finish().expect("finish"));

        assert_eq!(
            all,
            vec![
                SseDataFrame::Data("{\"part\": \"你好🚀\"}\n{\"line\": 2}".to_owned()),
                SseDataFrame::Done,
            ]
        );
    }

    #[test]
    fn sse_decoder_enforces_utf8_and_event_size_bounds_and_flushes_eof_without_trailing_newline() {
        let mut bad_utf8 = SseDataDecoder::new();
        assert_eq!(
            bad_utf8.push_bytes(b"data: \xff\xfe\n"),
            Err(ProtocolError::InvalidUtf8)
        );

        let mut bounded = SseDataDecoder::with_max_event_bytes(16);
        assert_eq!(
            bounded.push_bytes(b"data: 0123456789abcdef0123\n"),
            Err(ProtocolError::SseEventTooLarge { max_bytes: 16 })
        );

        let mut eof_flush = SseDataDecoder::new();
        assert!(
            eof_flush
                .push_bytes(b"data: {\"eof\":true}")
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            eof_flush.finish().unwrap(),
            vec![SseDataFrame::Data("{\"eof\":true}".to_owned())]
        );
    }
}
