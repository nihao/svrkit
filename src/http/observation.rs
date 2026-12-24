//! Correlation ID generation (RFC 9562 UUIDv7, zero external crates) and HTTP route inspection.

use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher as _, Hasher as _};
use std::sync::atomic::{AtomicU64, Ordering};

use axum::extract::MatchedPath;
use axum::http::request::Parts;

use crate::crypto::hex_lower;

static UUID_V7_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Generates a 16-byte RFC 9562 UUIDv7 using `now_ms` (48-bit big-endian UNIX milliseconds),
/// a 12-bit monotonic counter in `rand_a`, and OS-seeded [`RandomState`] entropy in `rand_b`.
#[must_use]
pub fn generate_uuid_v7_bytes(now_ms: i64) -> [u8; 16] {
    let ts_ms = u64::try_from(now_ms).unwrap_or(0) & 0x0000_ffff_ffff_ffff;
    let ts_bytes = ts_ms.to_be_bytes();

    let seq = UUID_V7_COUNTER.fetch_add(1, Ordering::Relaxed);
    let rand_a = (seq & 0x0fff) as u16;

    let mut hasher = RandomState::new().build_hasher();
    hasher.write_i64(now_ms);
    hasher.write_u64(seq);
    let rand_b = hasher.finish().to_be_bytes();

    let mut bytes = [0_u8; 16];
    bytes[0..6].copy_from_slice(&ts_bytes[2..8]);
    // Version 7 (0111) in high nibble + top 4 bits of 12-bit rand_a
    bytes[6] = 0x70 | (((rand_a >> 8) as u8) & 0x0f);
    bytes[7] = (rand_a & 0xff) as u8;
    // Variant RFC 4122/9562 (10xx) in top 2 bits + 62 bits of entropy
    bytes[8] = 0x80 | (rand_b[0] & 0x3f);
    bytes[9..16].copy_from_slice(&rand_b[1..8]);
    bytes
}

/// Formats an RFC 9562 UUIDv7 correlation ID (`xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`).
#[must_use]
pub fn generate_correlation_id(now_ms: i64) -> String {
    let bytes = generate_uuid_v7_bytes(now_ms);
    let hex = hex_lower(&bytes);
    let mut out = String::with_capacity(36);
    out.push_str(&hex[0..8]);
    out.push('-');
    out.push_str(&hex[8..12]);
    out.push('-');
    out.push_str(&hex[12..16]);
    out.push('-');
    out.push_str(&hex[16..20]);
    out.push('-');
    out.push_str(&hex[20..32]);
    out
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
    use axum::http::Request;

    use super::*;

    #[test]
    fn uuid_v7_encodes_timestamp_version_variant_and_uniqueness() {
        let ts_ms = 1_709_251_199_123_i64;
        let b1 = generate_uuid_v7_bytes(ts_ms);
        let b2 = generate_uuid_v7_bytes(ts_ms);

        assert_ne!(b1, b2);
        // Check 48-bit ms timestamp
        let mut ts_buf = [0_u8; 8];
        ts_buf[2..8].copy_from_slice(&b1[0..6]);
        assert_eq!(u64::from_be_bytes(ts_buf), ts_ms as u64);
        // Version 7
        assert_eq!(b1[6] >> 4, 0x07);
        // Variant 10xx
        assert_eq!(b1[8] >> 6, 0b10);

        let id = generate_correlation_id(ts_ms);
        assert_eq!(id.len(), 36);
        assert_eq!(&id[14..15], "7");
        let variant_nibble = u8::from_str_radix(&id[19..20], 16).unwrap();
        assert!((0x8..=0xb).contains(&variant_nibble));
    }

    #[test]
    fn route_template_and_target_uri_extract_paths_and_queries() {
        let req = Request::builder()
            .uri("/v1/items/42?expand=true")
            .body(Body::empty())
            .unwrap();
        let (parts, _body) = req.into_parts();
        assert_eq!(route_template(&parts), "/v1/items/42");
        assert_eq!(target_uri(&parts), "/v1/items/42?expand=true");
    }
}
