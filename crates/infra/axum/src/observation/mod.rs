//! Correlation ID generation (RFC 9562 UUIDv7 via `uuid`), HTTP route inspection,
//! `tokio::task_local!` request observation context, drop-safe completion hooks, and HTTP metrics
//! collectors.

mod context;
mod middleware;

pub use crate::middleware::metrics::{HttpMetricsCollector, HttpMetricsSnapshot, LatencyBuckets};
pub use context::{
    CURRENT_OBSERVED_CONTEXT, CorrelationIdStrategy, HEADER_CORRELATION_ID, HEADER_REQUEST_ID,
    MAX_CORRELATION_ID_LEN, ObservedContext, current_correlation_id, current_observed_context,
    current_request_id, extract_sanitized_header, generate_correlation_id, generate_uuid_v7_bytes,
    is_canonical_uuid, route_template, sanitize_request_id, scope_observed_context,
    spawn_with_observed_context, target_uri,
};
pub use middleware::{
    ObservationConfig, ObservationHook, RequestCompletion, RequestOutcome, ResponseMetaSlot,
    with_observation,
};

pub(crate) use middleware::with_single_http_trace;
