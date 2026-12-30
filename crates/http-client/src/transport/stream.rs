//! Truly incremental bounded HTTP response streaming and transport-agnostic
//! [`OutboundExchange`] abstraction with 3-tier timeouts and `CancellationToken` preemption.

use std::fmt;
use std::time::Duration;

use bytes::Bytes;
use http::{HeaderMap, Request, Response, StatusCode};
use serde::de::DeserializeOwned;
use svrkit_core::BoxFuture;
use svrkit_core::runtime::cancel::CancellationToken;

use super::client::classify_reqwest_error;
use super::config::TransportError;

/// Incremental body chunk stream returned by a custom [`OutboundExchange`].
pub trait OutboundBodyStream: Send {
    /// Reads the next chunk from the stream, or `Ok(None)` at EOF.
    fn next_chunk(&mut self) -> BoxFuture<'_, Result<Option<Bytes>, TransportError>>;
}

pub(crate) enum ExchangeBody {
    Buffered(Option<Bytes>),
    Stream(Box<dyn OutboundBodyStream>),
}

/// Response head and body returned by a custom [`OutboundExchange`].
pub struct ExchangeResponse {
    pub(crate) status: StatusCode,
    pub(crate) headers: HeaderMap,
    pub(crate) content_length: Option<u64>,
    pub(crate) body: ExchangeBody,
}

impl fmt::Debug for ExchangeResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExchangeResponse")
            .field("status", &self.status)
            .field("header_count", &self.headers.len())
            .field("content_length", &self.content_length)
            .finish()
    }
}

impl ExchangeResponse {
    /// Constructs a buffered [`ExchangeResponse`] from a standard [`http::Response<Bytes>`].
    #[must_use]
    pub fn from_http(response: Response<Bytes>) -> Self {
        let (parts, body) = response.into_parts();
        let content_length = parts
            .headers
            .get(http::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<u64>().ok());
        Self {
            status: parts.status,
            headers: parts.headers,
            content_length,
            body: ExchangeBody::Buffered(if body.is_empty() { None } else { Some(body) }),
        }
    }

    /// Constructs a streaming [`ExchangeResponse`] yielding incremental chunks from `stream`.
    #[must_use]
    pub fn streaming<S>(
        status: StatusCode,
        headers: HeaderMap,
        content_length: Option<u64>,
        stream: S,
    ) -> Self
    where
        S: OutboundBodyStream + 'static,
    {
        Self {
            status,
            headers,
            content_length,
            body: ExchangeBody::Stream(Box::new(stream)),
        }
    }
}

/// Transport-agnostic outbound HTTP exchange hook for custom or in-memory test adapters
/// (such as `svrkit_testing::http_client_from_router`).
pub trait OutboundExchange: Send + Sync {
    /// Dispatches an outbound [`http::Request<Bytes>`] and returns the response head + body stream.
    fn exchange(
        &self,
        request: Request<Bytes>,
    ) -> BoxFuture<'_, Result<ExchangeResponse, TransportError>>;
}

pub(crate) struct RawResponseHead {
    pub(crate) status: u16,
    pub(crate) headers: Vec<(String, String)>,
    pub(crate) content_length: Option<u64>,
    pub(crate) source: RawChunkSource,
}

pub(crate) enum RawChunkSource {
    Reqwest(reqwest::Response),
    Exchange(ExchangeBody),
}

impl RawChunkSource {
    async fn next_raw_chunk(&mut self) -> Result<Option<Bytes>, TransportError> {
        match self {
            Self::Reqwest(resp) => resp.chunk().await.map_err(classify_reqwest_error),
            Self::Exchange(ExchangeBody::Buffered(slot)) => Ok(slot.take()),
            Self::Exchange(ExchangeBody::Stream(stream)) => stream.next_chunk().await,
        }
    }
}

/// Truly incremental, bounded HTTP response stream enforcing `chunk_idle_timeout`,
/// `total_wall_timeout`, `max_response_bytes`, and [`CancellationToken`] preemption on every chunk.
pub struct StreamResponse {
    status: u16,
    headers: Vec<(String, String)>,
    source: RawChunkSource,
    started_at: tokio::time::Instant,
    chunk_idle_timeout: Duration,
    total_wall_timeout: Duration,
    max_response_bytes: usize,
    bytes_read: usize,
    cancel: Option<CancellationToken>,
    finished: bool,
}

impl fmt::Debug for StreamResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StreamResponse")
            .field("status", &self.status)
            .field("bytes_read", &self.bytes_read)
            .field("max_response_bytes", &self.max_response_bytes)
            .field("finished", &self.finished)
            .finish()
    }
}

impl StreamResponse {
    #[expect(
        clippy::too_many_arguments,
        reason = "internal constructor forwarding validated dispatch budgets"
    )]
    pub(crate) fn new(
        status: u16,
        headers: Vec<(String, String)>,
        source: RawChunkSource,
        started_at: tokio::time::Instant,
        chunk_idle_timeout: Duration,
        total_wall_timeout: Duration,
        max_response_bytes: usize,
        cancel: Option<CancellationToken>,
    ) -> Self {
        Self {
            status,
            headers,
            source,
            started_at,
            chunk_idle_timeout,
            total_wall_timeout,
            max_response_bytes,
            bytes_read: 0,
            cancel,
            finished: false,
        }
    }

    /// Returns the HTTP status code.
    #[must_use]
    pub const fn status(&self) -> u16 {
        self.status
    }

    /// Returns `true` when the HTTP status code is in `200..=299`.
    #[must_use]
    pub const fn is_success(&self) -> bool {
        matches!(self.status, 200..=299)
    }

    /// Returns all response headers as `(name, value)` pairs.
    #[must_use]
    pub fn headers(&self) -> &[(String, String)] {
        &self.headers
    }

    /// Returns the first response header matching `name` (ASCII case-insensitive).
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// Returns the number of response body bytes read so far.
    #[must_use]
    pub const fn bytes_read(&self) -> usize {
        self.bytes_read
    }

    /// Reads the next non-empty byte chunk incrementally, enforcing `chunk_idle_timeout`,
    /// `total_wall_timeout`, `max_response_bytes`, and [`CancellationToken`] preemption.
    pub async fn next_chunk(&mut self) -> Result<Option<Bytes>, TransportError> {
        if self.finished {
            return Ok(None);
        }

        loop {
            if self
                .cancel
                .as_ref()
                .is_some_and(CancellationToken::is_cancelled)
            {
                self.finished = true;
                return Err(TransportError::Cancelled);
            }

            let now = tokio::time::Instant::now();
            let wall_deadline =
                svrkit_core::runtime::checked_deadline(self.started_at, self.total_wall_timeout);
            if now >= wall_deadline {
                self.finished = true;
                return Err(TransportError::TotalWallTimeout {
                    timeout: self.total_wall_timeout,
                });
            }

            let idle_deadline =
                svrkit_core::runtime::checked_deadline(now, self.chunk_idle_timeout);
            let effective_deadline = idle_deadline.min(wall_deadline);

            let chunk_res = tokio::select! {
                biased;
                () = wait_for_cancel(self.cancel.as_ref()) => {
                    self.finished = true;
                    return Err(TransportError::Cancelled);
                }
                () = tokio::time::sleep_until(effective_deadline) => {
                    self.finished = true;
                    return Err(if wall_deadline <= idle_deadline {
                        TransportError::TotalWallTimeout { timeout: self.total_wall_timeout }
                    } else {
                        TransportError::ChunkIdleTimeout { timeout: self.chunk_idle_timeout }
                    });
                }
                next = self.source.next_raw_chunk() => next,
            };

            match chunk_res {
                Ok(None) => {
                    self.finished = true;
                    return Ok(None);
                }
                Ok(Some(chunk)) => {
                    if chunk.is_empty() {
                        continue;
                    }
                    let next_total = self.bytes_read.checked_add(chunk.len());
                    if next_total.is_none_or(|total| total > self.max_response_bytes) {
                        self.finished = true;
                        return Err(TransportError::ResponseTooLarge {
                            max_bytes: self.max_response_bytes,
                        });
                    }
                    self.bytes_read = next_total.unwrap_or(self.max_response_bytes);
                    return Ok(Some(chunk));
                }
                Err(err) => {
                    self.finished = true;
                    return Err(err);
                }
            }
        }
    }

    /// Incrementally collects the full response body into [`Bytes`] within `max_response_bytes`.
    pub async fn into_bytes(mut self) -> Result<Bytes, TransportError> {
        let Some(first) = self.next_chunk().await? else {
            return Ok(Bytes::new());
        };
        let Some(second) = self.next_chunk().await? else {
            return Ok(first);
        };
        let mut buf = Vec::with_capacity(first.len().saturating_add(second.len()));
        buf.extend_from_slice(&first);
        buf.extend_from_slice(&second);
        while let Some(chunk) = self.next_chunk().await? {
            buf.extend_from_slice(&chunk);
        }
        Ok(Bytes::from(buf))
    }

    /// Incrementally collects the status, response headers, and bounded raw body bytes.
    pub async fn into_raw_parts(
        mut self,
    ) -> Result<(u16, Vec<(String, String)>, Bytes), TransportError> {
        let status = self.status;
        let headers = std::mem::take(&mut self.headers);
        let body = self.into_bytes().await?;
        Ok((status, headers, body))
    }

    /// Incrementally collects the full response body into a UTF-8 [`String`].
    pub async fn into_string(mut self) -> Result<String, TransportError> {
        let mut buf = Vec::new();
        while let Some(chunk) = self.next_chunk().await? {
            buf.extend_from_slice(&chunk);
        }
        String::from_utf8(buf).map_err(|_| TransportError::InvalidUtf8)
    }

    /// Incrementally collects the response body and deserializes it as JSON.
    pub async fn into_json<T: DeserializeOwned>(self) -> Result<T, TransportError> {
        let bytes = self.into_bytes().await?;
        serde_json::from_slice(&bytes).map_err(|_| TransportError::ResponseDeserialization)
    }
}

pub(crate) async fn wait_for_cancel(token: Option<&CancellationToken>) {
    match token {
        Some(t) => t.cancelled().await,
        None => std::future::pending().await,
    }
}
