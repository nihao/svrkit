//! Incremental, zero-I/O Server-Sent Events (`text/event-stream`) frame decoder backed by
//! [`svrkit_http::sse::SseDecoder`], preserving optional SSE `event:` names alongside `data:`.

use svrkit_http::sse::{SseDecodeError, SseDecoder, SseItem};

use crate::chat::ProtocolError;

/// Decoded Server-Sent Events frame preserving optional `event:` alongside `data:`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SseDataFrame {
    /// Joined multi-line `data:` payload with optional SSE `event:` field.
    Event { event: Option<String>, data: String },
    /// Terminal `[DONE]` sentinel frame.
    Done,
}

impl SseDataFrame {
    /// Creates an unnamed SSE data frame (`event: None`).
    #[must_use]
    pub fn data(data: impl Into<String>) -> Self {
        Self::Event {
            event: None,
            data: data.into(),
        }
    }

    /// Creates a named SSE data frame (`event: Some(...)`).
    #[must_use]
    pub fn event(event: impl Into<String>, data: impl Into<String>) -> Self {
        Self::Event {
            event: Some(event.into()),
            data: data.into(),
        }
    }

    /// Returns the SSE `event:` field name, if present.
    #[must_use]
    pub fn event_name(&self) -> Option<&str> {
        match self {
            Self::Event { event, .. } => event.as_deref(),
            Self::Done => None,
        }
    }

    /// Returns the joined `data:` payload, or `None` for [`Self::Done`].
    #[must_use]
    pub fn data_str(&self) -> Option<&str> {
        match self {
            Self::Event { data, .. } => Some(data.as_str()),
            Self::Done => None,
        }
    }
}

/// Incremental, zero-I/O Server-Sent Events frame decoder preserving `event:` and `data:`.
///
/// Correctly handles:
/// - arbitrary byte chunk splits (including mid-UTF-8 multibyte sequences and split `\r\n`),
/// - LF (`\n`), CRLF (`\r\n`), and bare CR (`\r`) line endings,
/// - optional leading UTF-8 BOM,
/// - `event:` names paired with multi-line `data:` fields joined by `\n`,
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
    decoder: SseDecoder,
}

impl Default for SseDataDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl SseDataDecoder {
    /// Creates a decoder with [`svrkit_http::sse::DEFAULT_MAX_SSE_EVENT_BYTES`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            decoder: SseDecoder::new(),
        }
    }

    /// Creates a decoder enforcing a custom maximum buffered byte count per SSE event.
    #[must_use]
    pub const fn with_max_event_bytes(max_event_bytes: usize) -> Self {
        Self {
            decoder: SseDecoder::with_max_event_bytes(max_event_bytes),
        }
    }

    /// Feeds raw bytes from the next network chunk and emits all completed [`SseDataFrame`]s.
    pub fn push_bytes(&mut self, chunk: &[u8]) -> Result<Vec<SseDataFrame>, ProtocolError> {
        let items = self.decoder.push_bytes(chunk).map_err(map_decode_error)?;
        Ok(map_sse_items(items))
    }

    /// Flushes any trailing unterminated line and pending `data:` payload at stream EOF.
    pub fn finish(&mut self) -> Result<Vec<SseDataFrame>, ProtocolError> {
        let items = self
            .decoder
            .finish_flushing_trailing()
            .map_err(map_decode_error)?;
        Ok(map_sse_items(items))
    }
}

const fn map_decode_error(err: SseDecodeError) -> ProtocolError {
    match err {
        SseDecodeError::EventTooLarge { max_bytes } => {
            ProtocolError::SseEventTooLarge { max_bytes }
        }
        SseDecodeError::InvalidUtf8(_) => ProtocolError::InvalidUtf8,
    }
}

fn map_sse_items(items: Vec<SseItem>) -> Vec<SseDataFrame> {
    items
        .into_iter()
        .filter_map(|item| match item {
            SseItem::Frame(frame) => {
                if frame.data.trim() == "[DONE]" {
                    Some(SseDataFrame::Done)
                } else {
                    Some(SseDataFrame::Event {
                        event: frame.event,
                        data: frame.data,
                    })
                }
            }
            SseItem::Comment(_) => None,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sse_decoder_preserves_event_name_across_cross_chunk_utf8_crlf_multiline_and_done()
    -> Result<(), ProtocolError> {
        let raw = "\u{feff}: keep-alive comment\r\nevent: content_block_delta\r\ndata: {\"part\": \"你好🚀\"}\r\ndata: {\"line\": 2}\r\n\r\ndata:[DONE]\r\n\r\n";
        let bytes = raw.as_bytes();

        // Feed 1 byte at a time to stress cross-chunk UTF-8 and split CRLF!
        let mut decoder = SseDataDecoder::new();
        let mut all = Vec::new();
        for b in bytes {
            all.extend(decoder.push_bytes(&[*b])?);
        }
        all.extend(decoder.finish()?);

        assert_eq!(
            all,
            vec![
                SseDataFrame::event(
                    "content_block_delta",
                    "{\"part\": \"你好🚀\"}\n{\"line\": 2}",
                ),
                SseDataFrame::Done,
            ]
        );
        Ok(())
    }

    #[test]
    fn sse_decoder_enforces_utf8_and_event_size_bounds_and_flushes_eof_without_trailing_newline()
    -> Result<(), ProtocolError> {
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
        assert!(eof_flush.push_bytes(b"data: {\"eof\":true}")?.is_empty());
        assert_eq!(
            eof_flush.finish()?,
            vec![SseDataFrame::data("{\"eof\":true}")]
        );
        Ok(())
    }
}
