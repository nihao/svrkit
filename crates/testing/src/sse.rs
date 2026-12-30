//! WHATWG Server-Sent Events (SSE) incremental parser helpers backed directly by
//! [`svrkit_web::protocol::sse`].

use std::collections::VecDeque;
use std::time::Duration;

use svrkit_web::protocol::sse::{SseDecodeError, SseDecoder, SseFrame, SseItem};

/// Type alias to [`svrkit_web::protocol::sse::SseDecodeError`] retained for test-suite ergonomics.
pub type SseParseError = SseDecodeError;

/// Bounds enforced when incrementally reading SSE frames or items from
/// [`crate::TestStreamResponse`].
#[non_exhaustive]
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
}

/// Incremental WHATWG Server-Sent Events parser operating on raw byte chunks, delegating to
/// [`svrkit_web::protocol::sse::SseDecoder`].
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
        Self::with_max_event_bytes(crate::response::DEFAULT_MAX_RESPONSE_BYTES)
    }

    pub(crate) fn with_max_event_bytes(max_bytes: usize) -> Self {
        Self {
            decoder: SseDecoder::with_max_event_bytes(max_bytes),
            ready: VecDeque::new(),
        }
    }

    pub(crate) const fn set_max_event_bytes(&mut self, max_bytes: usize) {
        self.decoder.set_max_event_bytes(max_bytes);
    }

    /// Feeds raw bytes into the parser, extracting all complete lines and dispatching completed
    /// frames into the internal queue.
    pub(crate) fn push_bytes(&mut self, chunk: &[u8]) -> Result<(), SseDecodeError> {
        let items = self.decoder.push_bytes(chunk)?;
        self.ready.extend(items);
        Ok(())
    }

    /// Signals EOF on the underlying stream, flushing any trailing line without waiting for more
    /// bytes. Per WHATWG SSE, an unterminated event block without a trailing blank line is not
    /// dispatched.
    pub(crate) fn finish(&mut self) -> Result<(), SseDecodeError> {
        let items = self.decoder.finish()?;
        self.ready.extend(items);
        Ok(())
    }

    pub(crate) fn pop_item(&mut self) -> Option<SseItem> {
        self.ready.pop_front()
    }
}

/// Parses all [`SseItem`]s (dispatched event frames and comment lines) from raw SSE response bytes
/// using [`svrkit_web::protocol::sse::SseDecoder`].
pub fn parse_sse_items(bytes: &[u8]) -> Result<Vec<SseItem>, SseParseError> {
    let mut decoder = SseDecoder::with_max_event_bytes(
        bytes.len().max(crate::response::DEFAULT_MAX_RESPONSE_BYTES),
    );
    let mut items = decoder.push_bytes(bytes)?;
    items.extend(decoder.finish()?);
    Ok(items)
}

/// Parses all dispatched [`SseFrame`]s (skipping comment-only heartbeat lines) from raw SSE
/// response bytes using [`svrkit_web::protocol::sse::SseDecoder`].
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
