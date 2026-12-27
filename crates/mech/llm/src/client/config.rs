//! Encapsulated configuration, split streaming timeouts, dual concurrency bulkheads, and
//! bounded pre-first-token retry policy for [`crate::LlmClient`].

use std::time::Duration;

/// Default timeout waiting for the upstream response status and headers (`30s`).
pub const DEFAULT_FIRST_BYTE_TIMEOUT: Duration = Duration::from_secs(30);
/// Default idle timeout between consecutive streaming SSE chunks (`45s`).
pub const DEFAULT_CHUNK_IDLE_TIMEOUT: Duration = Duration::from_secs(45);
/// Default total wall-clock timeout for non-streaming [`crate::LlmClient::complete`] calls (`60s`).
pub const DEFAULT_SYNC_TIMEOUT: Duration = Duration::from_secs(60);
/// Default optional maximum total duration for streaming calls (`10m`).
pub const DEFAULT_MAX_STREAM_DURATION: Option<Duration> = Some(Duration::from_secs(600));
/// Default maximum response body size (`4 MiB`).
pub const DEFAULT_MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
/// Default maximum concurrent in-flight non-streaming (`complete`) calls (`64`).
pub const DEFAULT_SYNC_MAX_IN_FLIGHT: usize = 64;
/// Default maximum concurrent in-flight streaming (`stream_complete`) calls (`32`).
pub const DEFAULT_STREAM_MAX_IN_FLIGHT: usize = 32;
/// Default initial retry backoff (`200ms`).
pub const DEFAULT_RETRY_INITIAL_BACKOFF: Duration = Duration::from_millis(200);
/// Default maximum capped retry backoff (`2s`).
pub const DEFAULT_RETRY_MAX_BACKOFF: Duration = Duration::from_secs(2);

/// Configuration validation errors for [`LlmClientConfig`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LlmConfigError {
    #[error("sync_max_in_flight bulkhead limit must be greater than zero")]
    ZeroSyncBulkhead,
    #[error("stream_max_in_flight bulkhead limit must be greater than zero")]
    ZeroStreamBulkhead,
    #[error("max_response_bytes must be greater than zero")]
    ZeroMaxResponseBytes,
}

/// Bounded pre-first-token transient retry policy for [`crate::LlmClient`].
///
/// Defaults to `max_retries = 0` (no implicit retries). When enabled (`max_retries > 0`), retries
/// apply **strictly before any token or stream event has been emitted**; once the first
/// [`crate::StreamEvent`] is yielded to the caller, mid-stream failures never retry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LlmRetryPolicy {
    max_retries: usize,
    initial_backoff: Duration,
    max_backoff: Duration,
    retry_on_unauthorized: bool,
}

impl Default for LlmRetryPolicy {
    fn default() -> Self {
        Self::disabled()
    }
}

impl LlmRetryPolicy {
    /// Disables automatic retries (`max_retries = 0`).
    #[must_use]
    pub const fn disabled() -> Self {
        Self {
            max_retries: 0,
            initial_backoff: DEFAULT_RETRY_INITIAL_BACKOFF,
            max_backoff: DEFAULT_RETRY_MAX_BACKOFF,
            retry_on_unauthorized: false,
        }
    }

    /// Creates a bounded exponential-backoff retry policy (up to `max_retries` retries after the
    /// initial attempt).
    #[must_use]
    pub const fn bounded(
        max_retries: usize,
        initial_backoff: Duration,
        max_backoff: Duration,
    ) -> Self {
        Self {
            max_retries,
            initial_backoff,
            max_backoff,
            retry_on_unauthorized: false,
        }
    }

    /// Controls whether a single `401 Unauthorized` triggers [`crate::port::TokenProvider::invalidate`]
    /// followed by a pre-first-token retry using a freshly fetched token.
    #[must_use]
    pub const fn with_retry_on_unauthorized(mut self, enabled: bool) -> Self {
        self.retry_on_unauthorized = enabled;
        self
    }

    /// Returns the maximum number of retry attempts after the initial request.
    #[must_use]
    pub const fn max_retries(&self) -> usize {
        self.max_retries
    }

    /// Returns the initial exponential backoff delay before the first retry.
    #[must_use]
    pub const fn initial_backoff(&self) -> Duration {
        self.initial_backoff
    }

    /// Returns the upper bound on per-attempt retry backoff delay.
    #[must_use]
    pub const fn max_backoff(&self) -> Duration {
        self.max_backoff
    }

    /// Returns whether `401 Unauthorized` triggers token invalidation and pre-first-token retry.
    #[must_use]
    pub const fn retries_on_unauthorized(&self) -> bool {
        self.retry_on_unauthorized
    }

    /// Computes the capped exponential backoff for 0-based `retry_index` (`0` = first retry).
    #[must_use]
    pub fn backoff_for_retry(&self, retry_index: usize) -> Duration {
        let shift = u32::try_from(retry_index).unwrap_or(u32::MAX).min(16);
        let multiplier = 1u32.checked_shl(shift).unwrap_or(u32::MAX);
        self.initial_backoff
            .saturating_mul(multiplier)
            .min(self.max_backoff)
    }
}

/// Encapsulated timeout, bulkhead, size-limit, and retry configuration for [`crate::LlmClient`].
///
/// Splits timeouts cleanly so long reasoning streams are governed by `first_byte_timeout` +
/// `chunk_idle_timeout` + optional `max_stream_duration` (default `10m`) rather than a short
/// shared wall-clock deadline, and isolates synchronous vs streaming concurrency via dual
/// bulkheads (`sync_max_in_flight` vs `stream_max_in_flight`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LlmClientConfig {
    first_byte_timeout: Duration,
    chunk_idle_timeout: Duration,
    sync_timeout: Duration,
    max_stream_duration: Option<Duration>,
    max_response_bytes: usize,
    sync_max_in_flight: usize,
    stream_max_in_flight: usize,
    retry_policy: LlmRetryPolicy,
}

impl Default for LlmClientConfig {
    fn default() -> Self {
        Self::new()
    }
}

impl LlmClientConfig {
    /// Creates an [`LlmClientConfig`] with production-safe streaming defaults:
    /// - `first_byte_timeout`: `30s`
    /// - `chunk_idle_timeout`: `45s`
    /// - `sync_timeout`: `60s`
    /// - `max_stream_duration`: `Some(10m)`
    /// - `max_response_bytes`: `4 MiB`
    /// - `sync_max_in_flight`: `64`
    /// - `stream_max_in_flight`: `32`
    /// - `retry_policy`: [`LlmRetryPolicy::disabled`]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            first_byte_timeout: DEFAULT_FIRST_BYTE_TIMEOUT,
            chunk_idle_timeout: DEFAULT_CHUNK_IDLE_TIMEOUT,
            sync_timeout: DEFAULT_SYNC_TIMEOUT,
            max_stream_duration: DEFAULT_MAX_STREAM_DURATION,
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
            sync_max_in_flight: DEFAULT_SYNC_MAX_IN_FLIGHT,
            stream_max_in_flight: DEFAULT_STREAM_MAX_IN_FLIGHT,
            retry_policy: LlmRetryPolicy::disabled(),
        }
    }

    /// Sets the timeout waiting for response status and headers (first byte).
    #[must_use]
    pub const fn with_first_byte_timeout(mut self, timeout: Duration) -> Self {
        self.first_byte_timeout = timeout;
        self
    }

    /// Sets the idle timeout between consecutive SSE chunks.
    #[must_use]
    pub const fn with_chunk_idle_timeout(mut self, timeout: Duration) -> Self {
        self.chunk_idle_timeout = timeout;
        self
    }

    /// Sets the total wall-clock timeout for non-streaming `complete()` calls.
    #[must_use]
    pub const fn with_sync_timeout(mut self, timeout: Duration) -> Self {
        self.sync_timeout = timeout;
        self
    }

    /// Sets the optional maximum wall-clock duration for streaming `stream_complete()` calls
    /// (`None` disables the total stream cap while keeping `first_byte_timeout` and
    /// `chunk_idle_timeout` enforced).
    #[must_use]
    pub const fn with_max_stream_duration(mut self, duration: Option<Duration>) -> Self {
        self.max_stream_duration = duration;
        self
    }

    /// Sets the maximum allowed response body size in bytes.
    #[must_use]
    pub const fn with_max_response_bytes(mut self, max_bytes: usize) -> Self {
        self.max_response_bytes = max_bytes;
        self
    }

    /// Sets the concurrency bulkhead permit count for non-streaming `complete()` calls.
    #[must_use]
    pub const fn with_sync_max_in_flight(mut self, limit: usize) -> Self {
        self.sync_max_in_flight = limit;
        self
    }

    /// Sets the concurrency bulkhead permit count for streaming `stream_complete()` calls.
    #[must_use]
    pub const fn with_stream_max_in_flight(mut self, limit: usize) -> Self {
        self.stream_max_in_flight = limit;
        self
    }

    /// Configures the bounded pre-first-token transient retry policy.
    #[must_use]
    pub const fn with_retry_policy(mut self, policy: LlmRetryPolicy) -> Self {
        self.retry_policy = policy;
        self
    }

    /// Validates all non-zero invariants on this configuration.
    pub const fn validate(&self) -> Result<(), LlmConfigError> {
        if self.sync_max_in_flight == 0 {
            return Err(LlmConfigError::ZeroSyncBulkhead);
        }
        if self.stream_max_in_flight == 0 {
            return Err(LlmConfigError::ZeroStreamBulkhead);
        }
        if self.max_response_bytes == 0 {
            return Err(LlmConfigError::ZeroMaxResponseBytes);
        }
        Ok(())
    }

    #[must_use]
    pub const fn first_byte_timeout(&self) -> Duration {
        self.first_byte_timeout
    }

    #[must_use]
    pub const fn chunk_idle_timeout(&self) -> Duration {
        self.chunk_idle_timeout
    }

    #[must_use]
    pub const fn sync_timeout(&self) -> Duration {
        self.sync_timeout
    }

    #[must_use]
    pub const fn max_stream_duration(&self) -> Option<Duration> {
        self.max_stream_duration
    }

    #[must_use]
    pub const fn max_response_bytes(&self) -> usize {
        self.max_response_bytes
    }

    #[must_use]
    pub const fn sync_max_in_flight(&self) -> usize {
        self.sync_max_in_flight
    }

    #[must_use]
    pub const fn stream_max_in_flight(&self) -> usize {
        self.stream_max_in_flight
    }

    #[must_use]
    pub const fn retry_policy(&self) -> LlmRetryPolicy {
        self.retry_policy
    }
}
