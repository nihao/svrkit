//! Problem-JSON Axum 0.8 request extractors, conditional precondition extractors, and
//! policy-driven `Idempotency-Key` extraction.

pub mod extractors;
pub mod idempotency;
pub mod pagination;
pub mod preconditions;

pub use extractors::{
    ClientIp, Json, OptionalClientIp, ParsedJson, Path, Query, TrustedProxyPolicyLayer,
    TrustedProxyPolicyService,
};
pub use idempotency::{
    ExtractedIdempotencyKey, ExtractedIdempotencyMismatchPolicy, IdempotencyMismatchPolicyLayer,
    IdempotencyPolicyLayer, Idempotent, OptionalIdempotencyKey, RequiredIdempotencyKey,
    extract_idempotency_key,
};
pub use pagination::{CursorQuery, CursorRequest, NumberedQuery, NumberedRequest};
pub use preconditions::PreconditionHeaders;
