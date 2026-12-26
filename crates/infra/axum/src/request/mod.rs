//! Problem-JSON Axum 0.8 request extractors, conditional precondition extractors, and
//! policy-driven `Idempotency-Key` extraction.

pub mod extractors;
pub mod idempotency;
pub mod pagination;
pub mod preconditions;

pub use extractors::{Json, ParsedJson, Path, Query};
pub use idempotency::{
    CURRENT_IDEMPOTENCY_MISMATCH_POLICY, ExtractedIdempotencyKey, IdempotencyMismatchPolicyLayer,
    IdempotencyPolicyLayer, OptionalIdempotencyKey, RequiredIdempotencyKey,
    current_idempotency_mismatch_policy, extract_idempotency_key,
};
pub use pagination::{CursorQuery, CursorRequest, NumberedQuery, NumberedRequest};
pub use preconditions::{IfMatchVersion, IfMatchVersionAllowZero, PreconditionHeaders};
