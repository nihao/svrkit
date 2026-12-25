//! Pure, zero-I/O OpenAPI 3.1 JSON-AST audit kernel, security closure verifier, and
//! deterministic canonical JSON serializer (`SK-AR-02`).

mod audit;
mod canonical;
mod security;

pub use audit::{audit_openapi_31, audit_openapi_31_with_policy};
pub use canonical::{
    CanonicalJson, canonical_openapi_sha256, canonicalize_value, decode_json_pointer_token,
    encode_json_pointer_token, evaluate_openapi_snapshot_drift, to_canonical_json,
    to_canonical_json_pretty,
};
pub use security::audit_security_closure;

#[cfg(feature = "fs")]
pub(crate) use canonical::first_differing_line;
pub(crate) use canonical::{
    parse_local_json_pointer, resolve_json_pointer_tokens, resolve_local_ref_chain,
    sorted_object_entries,
};
