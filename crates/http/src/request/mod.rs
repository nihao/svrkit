//! Problem-JSON Axum 0.8 request extractors, conditional precondition extractors, and
//! policy-driven `Idempotency-Key` extraction.

pub mod extractors;
pub mod idempotency;
pub mod preconditions;

pub use extractors::{Json, ParsedJson, Path, Query};
pub use idempotency::{
    ExtractedIdempotencyKey, ExtractedIdempotencyKey as IdempotencyKey, IdempotencyPolicyLayer,
    OptionalIdempotencyKey, RequiredIdempotencyKey, extract_idempotency_key,
};
pub use preconditions::{IfMatchVersion, IfMatchVersionAllowZero, PreconditionHeaders};
