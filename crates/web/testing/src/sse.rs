//! WHATWG Server-Sent Events (SSE) incremental parser helpers backed by [`svrkit_http::sse`].

use std::collections::VecDeque;
use std::time::Duration;

use svrkit_http::sse::{SseDecodeError, SseDecoder};
pub use svrkit_http::sse::{SseFrame, SseItem};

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

/// Incremental WHATWG Server-Sent Events parser operating on raw byte chunks, delegating to
/// [`svrkit_http::sse::SseDecoder`].
#[derive(Debug)]
pub(crate) struct SseIncrementalParser {
    decoder: SseDecoder,
    ready: VecDeque<SseItem>,
}

impl Default for SseIncrementalParser {
    fn default() -> Self {
        Self::new()
    }
}

impl SseIncrementalParser {
    pub(crate) fn new() -> Self {
        Self {
            // Outer response/stream byte limits are enforced by `TestResponse`/`TestStreamResponse`.
            decoder: SseDecoder::unbounded(),
            ready: VecDeque::new(),
        }
    }

    /// Feeds raw bytes into the parser, extracting all complete lines and dispatching completed
    /// frames into the internal queue.
    pub(crate) fn push_bytes(&mut self, chunk: &[u8]) -> Result<(), std::str::Utf8Error> {
        match self.decoder.push_bytes(chunk) {
            Ok(items) => {
                self.ready.extend(items);
                Ok(())
            }
            Err(SseDecodeError::InvalidUtf8(err)) => Err(err),
            Err(SseDecodeError::EventTooLarge { .. }) => {
                unreachable!("unbounded SseDecoder never emits EventTooLarge")
            }
        }
    }

    /// Signals EOF on the underlying stream, flushing any trailing line without waiting for more
    /// bytes. Per WHATWG SSE, an unterminated event block without a trailing blank line is not
    /// dispatched.
    pub(crate) fn finish(&mut self) -> Result<(), std::str::Utf8Error> {
        match self.decoder.finish() {
            Ok(items) => {
                self.ready.extend(items);
                Ok(())
            }
            Err(SseDecodeError::InvalidUtf8(err)) => Err(err),
            Err(SseDecodeError::EventTooLarge { .. }) => {
                unreachable!("unbounded SseDecoder never emits EventTooLarge")
            }
        }
    }

    pub(crate) fn pop_item(&mut self) -> Option<SseItem> {
        self.ready.pop_front()
    }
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
