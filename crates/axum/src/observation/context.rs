//! Correlation/request ID generation (RFC 9562 UUIDv7), header sanitization, Axum route
//! template helpers, and [`RequestContext`] re-exports (zero `tokio::task_local!`).

use std::sync::atomic::{AtomicU64, Ordering};

use axum::extract::MatchedPath;
use axum::http::request::Parts;
use uuid::{Timestamp, Uuid};

pub use svrkit_tower::{
    CorrelationIdStrategy, HEADER_CORRELATION_ID, HEADER_REQUEST_ID, MAX_CORRELATION_ID_LEN,
    RequestContext, extract_sanitized_header, is_canonical_uuid, sanitize_request_id,
};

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

#[cfg(test)]
mod tests {
    use axum::body::Body;
    use axum::extract::Request;
    use axum::http::{HeaderMap, HeaderName, HeaderValue};

    use super::*;

    #[test]
    fn uuid_v7_encodes_timestamp_version_variant_and_uniqueness()
    -> Result<(), Box<dyn std::error::Error>> {
        let ts_ms = 1_709_251_199_123_i64;
        let b1 = generate_uuid_v7_bytes(ts_ms);
        let b2 = generate_uuid_v7_bytes(ts_ms);
        assert_ne!(b1, b2);

        let parsed_b1 = Uuid::from_bytes(b1);
        assert_eq!(parsed_b1.get_version(), Some(uuid::Version::SortRand));
        assert_eq!(parsed_b1.get_variant(), uuid::Variant::RFC4122);
        let ts = parsed_b1.get_timestamp().ok_or("missing v7 timestamp")?;
        assert_eq!(ts.to_unix(), (1_709_251_199, 123_000_000));

        let id = generate_correlation_id(ts_ms);
        assert_eq!(id.len(), 36);
        assert!(is_canonical_uuid(&id));
        Ok(())
    }

    #[test]
    fn route_template_target_uri_and_sanitizers_work() -> Result<(), Box<dyn std::error::Error>> {
        let req = Request::builder()
            .uri("/v1/items/42?expand=true")
            .body(Body::empty())?;
        let (parts, _body) = req.into_parts();
        assert_eq!(route_template(&parts), "/v1/items/42");
        assert_eq!(target_uri(&parts), "/v1/items/42?expand=true");

        assert_eq!(
            sanitize_request_id("  req-1_a.b:2  "),
            Some("req-1_a.b:2".to_owned())
        );
        assert_eq!(sanitize_request_id("has space"), None);
        assert!(is_canonical_uuid("550e8400-e29b-41d4-a716-446655440000"));
        assert!(!is_canonical_uuid("550e8400e29b41d4a716446655440000"));

        let mut headers = HeaderMap::new();
        let name = HeaderName::from_static(HEADER_REQUEST_ID);
        headers.insert(name.clone(), HeaderValue::from_static("ok-123"));
        assert_eq!(
            extract_sanitized_header(&headers, &name),
            Some("ok-123".to_owned())
        );
        headers.append(name.clone(), HeaderValue::from_static("dup-456"));
        assert_eq!(extract_sanitized_header(&headers, &name), None);
        Ok(())
    }
}
