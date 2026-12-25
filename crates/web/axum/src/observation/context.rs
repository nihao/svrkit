//! Correlation/request ID generation (RFC 9562 UUIDv7), header sanitization, route template
//! helpers, and `tokio::task_local!` [`ObservedContext`] propagation.

use std::any::Any;
use std::fmt;
use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use axum::extract::MatchedPath;
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderName};
use tracing::Instrument as _;
use uuid::{Timestamp, Uuid};

use crate::headers::single_header;

/// Standard request identifier HTTP header name (`x-request-id`).
pub const HEADER_REQUEST_ID: &str = "x-request-id";
/// Standard correlation identifier HTTP header name (`x-correlation-id`).
pub const HEADER_CORRELATION_ID: &str = "x-correlation-id";
/// Maximum accepted byte length for incoming request or correlation IDs.
pub const MAX_CORRELATION_ID_LEN: usize = 128;

static UUID_V7_COUNTER: AtomicU64 = AtomicU64::new(0);

fn generate_uuid_v7(now_ms: i64) -> Uuid {
    let ts_ms = u64::try_from(now_ms).unwrap_or(0);
    let secs = ts_ms / 1_000;
    let subsec_nanos = u32::try_from((ts_ms % 1_000) * 1_000_000).unwrap_or(0);
    let seq = u128::from(UUID_V7_COUNTER.fetch_add(1, Ordering::Relaxed) & 0x0fff);
    Uuid::new_v7(Timestamp::from_unix_time(secs, subsec_nanos, seq, 12))
}

/// Generates a 16-byte RFC 9562 UUIDv7 using `now_ms` (48-bit big-endian UNIX milliseconds),
/// a 12-bit monotonic counter in `rand_a`, and OS CSPRNG entropy in `rand_b`.
#[must_use]
pub fn generate_uuid_v7_bytes(now_ms: i64) -> [u8; 16] {
    *generate_uuid_v7(now_ms).as_bytes()
}

/// Formats an RFC 9562 UUIDv7 correlation ID (`xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`).
#[must_use]
pub fn generate_correlation_id(now_ms: i64) -> String {
    generate_uuid_v7(now_ms).hyphenated().to_string()
}

/// Returns the matched Axum route template (e.g. `/users/{id}`), falling back to the raw URI path.
#[must_use]
pub fn route_template(parts: &Parts) -> &str {
    parts
        .extensions
        .get::<MatchedPath>()
        .map(MatchedPath::as_str)
        .unwrap_or_else(|| parts.uri.path())
}

/// Returns the request target `path?query` (or `path` if no query is present).
#[must_use]
pub fn target_uri(parts: &Parts) -> &str {
    parts
        .uri
        .path_and_query()
        .map_or(parts.uri.path(), |pq| pq.as_str())
}

/// Validates and trims an incoming request/correlation identifier.
///
/// Accepts non-empty strings up to [`MAX_CORRELATION_ID_LEN`] bytes containing only ASCII
/// alphanumeric characters or `-`, `_`, `.`, `:`.
#[must_use]
pub fn sanitize_request_id(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_CORRELATION_ID_LEN
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
    {
        return None;
    }
    Some(trimmed.to_owned())
}

/// Extracts a single header `name` and sanitizes it with [`sanitize_request_id`].
///
/// Duplicate, non-UTF8, empty, overlong, or invalid-character headers return `None`.
#[must_use]
pub fn extract_sanitized_header(headers: &HeaderMap, name: &HeaderName) -> Option<String> {
    let raw = single_header(headers, name).ok()??;
    sanitize_request_id(raw)
}

fn parse_canonical_uuid(raw: &str) -> Option<Uuid> {
    (raw.len() == uuid::fmt::Hyphenated::LENGTH)
        .then(|| Uuid::try_parse(raw).ok())
        .flatten()
}

/// Returns `true` if `raw` is a canonical 36-character `8-4-4-4-12` ASCII hexadecimal UUID.
#[must_use]
pub fn is_canonical_uuid(raw: &str) -> bool {
    parse_canonical_uuid(raw).is_some()
}

/// Per-request observation metadata stored in request extensions and [`CURRENT_OBSERVED_CONTEXT`].
#[derive(Clone)]
pub struct ObservedContext {
    pub request_id: String,
    pub correlation_id: String,
    pub external_request_id: Option<String>,
    pub started_at_ms: i64,
    extra: Option<Arc<dyn Any + Send + Sync>>,
}

impl fmt::Debug for ObservedContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ObservedContext")
            .field("request_id", &self.request_id)
            .field("correlation_id", &self.correlation_id)
            .field("external_request_id", &self.external_request_id)
            .field("started_at_ms", &self.started_at_ms)
            .field("has_extra", &self.extra.is_some())
            .finish()
    }
}

impl ObservedContext {
    /// Attaches a typed metadata payload to this context, replacing any previous extra value.
    #[must_use]
    pub fn with_extra<T: Send + Sync + 'static>(mut self, val: T) -> Self {
        self.set_extra(val);
        self
    }

    /// Sets or replaces the typed metadata payload in place.
    pub fn set_extra<T: Send + Sync + 'static>(&mut self, val: T) {
        self.extra = Some(Arc::new(val));
    }

    /// Retrieves a reference to the typed metadata payload if present and matching `T`.
    #[must_use]
    pub fn extra<T: 'static>(&self) -> Option<&T> {
        self.extra
            .as_deref()
            .and_then(|val| val.downcast_ref::<T>())
    }
}

tokio::task_local! {
    /// Task-local active [`ObservedContext`] scoped by [`super::with_observation`] and
    /// [`scope_observed_context`].
    pub static CURRENT_OBSERVED_CONTEXT: ObservedContext;
}

/// Returns a clone of the active task-local [`ObservedContext`], if inside an observed request.
#[must_use]
pub fn current_observed_context() -> Option<ObservedContext> {
    CURRENT_OBSERVED_CONTEXT.try_with(Clone::clone).ok()
}

/// Returns the active task-local correlation ID, if inside an observed request.
#[must_use]
pub fn current_correlation_id() -> Option<String> {
    CURRENT_OBSERVED_CONTEXT
        .try_with(|ctx| ctx.correlation_id.clone())
        .ok()
}

/// Returns the active task-local request ID, if inside an observed request.
#[must_use]
pub fn current_request_id() -> Option<String> {
    CURRENT_OBSERVED_CONTEXT
        .try_with(|ctx| ctx.request_id.clone())
        .ok()
}

/// Wraps `fut` so it inherits both the current [`CURRENT_OBSERVED_CONTEXT`] (if active) and the
/// current [`tracing::Span`].
pub fn scope_observed_context<F: Future>(fut: F) -> impl Future<Output = F::Output> {
    let ctx = current_observed_context();
    let span = tracing::Span::current();
    async move {
        match ctx {
            Some(ctx) => CURRENT_OBSERVED_CONTEXT.scope(ctx, fut).await,
            None => fut.await,
        }
    }
    .instrument(span)
}

/// Spawns `fut` onto Tokio while propagating the active [`CURRENT_OBSERVED_CONTEXT`] and
/// [`tracing::Span`].
pub fn spawn_with_observed_context<F>(fut: F) -> tokio::task::JoinHandle<F::Output>
where
    F: Future + Send + 'static,
    F::Output: Send + 'static,
{
    tokio::spawn(scope_observed_context(fut))
}

/// Strategy for resolving `correlation_id` and `request_id` from incoming request headers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CorrelationIdStrategy {
    /// Prefers valid `x-correlation-id`, falls back to valid `x-request-id`, else generates UUIDv7.
    /// `request_id` uses valid `x-request-id` if present, else `correlation_id`.
    #[default]
    PreferCorrelationThenRequestId,
    /// Reads valid `x-request-id` as `external_request_id`; uses it lowercased as `correlation_id`
    /// only when [`is_canonical_uuid`] holds, else generates UUIDv7. `request_id` uses
    /// `external_request_id` if present, else `correlation_id`.
    RequestIdUuidOrV7,
}

impl CorrelationIdStrategy {
    pub(super) fn resolve(self, headers: &HeaderMap, started_at_ms: i64) -> ObservedContext {
        let req_header = HeaderName::from_static(HEADER_REQUEST_ID);
        let corr_header = HeaderName::from_static(HEADER_CORRELATION_ID);
        let external_request_id = extract_sanitized_header(headers, &req_header);

        let correlation_id = match self {
            Self::PreferCorrelationThenRequestId => extract_sanitized_header(headers, &corr_header)
                .or_else(|| external_request_id.clone())
                .unwrap_or_else(|| generate_correlation_id(started_at_ms)),
            Self::RequestIdUuidOrV7 => external_request_id
                .as_deref()
                .and_then(parse_canonical_uuid)
                .map_or_else(
                    || generate_correlation_id(started_at_ms),
                    |uuid| uuid.hyphenated().to_string(),
                ),
        };

        let request_id = external_request_id
            .clone()
            .unwrap_or_else(|| correlation_id.clone());

        ObservedContext {
            request_id,
            correlation_id,
            external_request_id,
            started_at_ms,
            extra: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use axum::body::Body;
    use axum::extract::Request;
    use axum::http::HeaderValue;

    use super::*;

    #[test]
    fn uuid_v7_encodes_timestamp_version_variant_and_uniqueness() {
        let ts_ms = 1_709_251_199_123_i64;
        let b1 = generate_uuid_v7_bytes(ts_ms);
        let b2 = generate_uuid_v7_bytes(ts_ms);

        assert_ne!(b1, b2);
        let mut ts_buf = [0_u8; 8];
        ts_buf[2..8].copy_from_slice(&b1[0..6]);
        assert_eq!(u64::from_be_bytes(ts_buf), ts_ms as u64);
        assert_eq!(b1[6] >> 4, 0x07);
        assert_eq!(b1[8] >> 6, 0b10);

        let parsed_b1 = Uuid::from_bytes(b1);
        assert_eq!(parsed_b1.get_version(), Some(uuid::Version::SortRand));
        assert_eq!(parsed_b1.get_variant(), uuid::Variant::RFC4122);
        assert_eq!(
            parsed_b1.get_timestamp().expect("v7 timestamp").to_unix(),
            (1_709_251_199, 123_000_000)
        );

        let id = generate_correlation_id(ts_ms);
        assert_eq!(id.len(), 36);
        assert!(is_canonical_uuid(&id));
        assert_eq!(&id[14..15], "7");
        let variant_nibble = u8::from_str_radix(&id[19..20], 16).expect("valid hex nibble");
        assert!((0x8..=0xb).contains(&variant_nibble));
        let parsed_id = Uuid::try_parse(&id).expect("valid uuid");
        assert_eq!(parsed_id.get_version(), Some(uuid::Version::SortRand));
        assert_eq!(parsed_id.get_variant(), uuid::Variant::RFC4122);
        assert_eq!(
            parsed_id.get_timestamp().expect("v7 timestamp").to_unix(),
            (1_709_251_199, 123_000_000)
        );

        // Explicit now_ms is never clamped by prior future timestamps, and negative values clamp to 0.
        let future = Uuid::from_bytes(generate_uuid_v7_bytes(2_000_000_000_999));
        let earlier = Uuid::from_bytes(generate_uuid_v7_bytes(1_700_000_000_042));
        let negative = Uuid::from_bytes(generate_uuid_v7_bytes(-500));
        assert_eq!(
            future.get_timestamp().expect("future ts").to_unix(),
            (2_000_000_000, 999_000_000)
        );
        assert_eq!(
            earlier.get_timestamp().expect("earlier ts").to_unix(),
            (1_700_000_000, 42_000_000)
        );
        assert_eq!(
            negative.get_timestamp().expect("clamped ts").to_unix(),
            (0, 0)
        );

        // High-volume same-millisecond uniqueness (including across 12-bit counter wraparound).
        let mut seen = std::collections::HashSet::with_capacity(5_000);
        for _ in 0..5_000 {
            let generated = generate_correlation_id(ts_ms);
            assert!(is_canonical_uuid(&generated));
            assert!(seen.insert(generated));
        }
    }

    #[test]
    fn route_template_and_target_uri_extract_paths_and_queries() {
        let req = Request::builder()
            .uri("/v1/items/42?expand=true")
            .body(Body::empty())
            .expect("valid request");
        let (parts, _body) = req.into_parts();
        assert_eq!(route_template(&parts), "/v1/items/42");
        assert_eq!(target_uri(&parts), "/v1/items/42?expand=true");
    }

    #[test]
    fn sanitizers_and_uuid_validation_enforce_strict_rules() {
        assert_eq!(
            sanitize_request_id("  req-1_a.b:2  "),
            Some("req-1_a.b:2".to_owned())
        );
        assert_eq!(sanitize_request_id(""), None);
        assert_eq!(sanitize_request_id("   "), None);
        assert_eq!(sanitize_request_id("has space"), None);
        assert_eq!(sanitize_request_id("bad/slash"), None);
        assert_eq!(
            sanitize_request_id(&"a".repeat(MAX_CORRELATION_ID_LEN)),
            Some("a".repeat(MAX_CORRELATION_ID_LEN))
        );
        assert_eq!(
            sanitize_request_id(&"a".repeat(MAX_CORRELATION_ID_LEN + 1)),
            None
        );

        assert!(is_canonical_uuid("550e8400-e29b-41d4-a716-446655440000"));
        assert!(is_canonical_uuid("550E8400-E29B-41D4-A716-446655440000"));
        assert!(!is_canonical_uuid("550e8400-e29b-41d4-a716-44665544000"));
        assert!(!is_canonical_uuid("550e8400_e29b_41d4_a716_446655440000"));
        assert!(!is_canonical_uuid("550e8400-e29b-41d4-a716-44665544000g"));
        // Reject non-canonical UUID encodings accepted by general parsers (simple, braced, URN).
        assert!(!is_canonical_uuid("550e8400e29b41d4a716446655440000"));
        assert!(!is_canonical_uuid("{550e8400-e29b-41d4-a716-446655440000}"));
        assert!(!is_canonical_uuid(
            "urn:uuid:550e8400-e29b-41d4-a716-446655440000"
        ));

        let mut headers = HeaderMap::new();
        let name = HeaderName::from_static(HEADER_REQUEST_ID);
        headers.insert(name.clone(), HeaderValue::from_static("ok-123"));
        assert_eq!(
            extract_sanitized_header(&headers, &name),
            Some("ok-123".to_owned())
        );
        headers.append(name.clone(), HeaderValue::from_static("dup-456"));
        assert_eq!(extract_sanitized_header(&headers, &name), None);
    }
}
