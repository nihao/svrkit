//! Correlation ID generation, Axum route inspection, extension-based [`RequestContext`]
//! propagation (zero `tokio::task_local!`), drop-safe completion hooks, and HTTP metrics.

mod context;
mod middleware;

pub use crate::middleware::metrics::{
    HttpMetricsCollector, HttpMetricsSnapshot, LatencyBuckets, RouteMetricsSnapshot,
    UNMATCHED_ROUTE_LABEL,
};
pub use context::{
    CorrelationIdStrategy, HEADER_CORRELATION_ID, HEADER_REQUEST_ID, MAX_CORRELATION_ID_LEN,
    RequestContext, extract_sanitized_header, generate_correlation_id, generate_uuid_v7_bytes,
    is_canonical_uuid, route_template, sanitize_request_id, target_uri,
};
pub use middleware::{
    CompletionBody, ObservationConfig, ObservationHook, RequestCompletion, RequestContextConfig,
    RequestContextHook, RequestContextLayer, RequestContextService, RequestOutcome,
    ResponseMetaSlot, with_observation, with_request_context,
};
