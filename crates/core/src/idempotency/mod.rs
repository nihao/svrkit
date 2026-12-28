//! Pure, protocol- and database-agnostic idempotency key/scope validation, canonical request
//! digest, transactional retry state machine, and replay evaluation.

mod key_replay;
mod tx;

pub use key_replay::{
    DEFAULT_RECEIPT_CODE, DigestBindingOutcome, GLOBAL_SCOPE_KIND, IdempotencyKey,
    IdempotencyKeyCharset, IdempotencyKeyError, IdempotencyOutcome, IdempotencyPolicy,
    IdempotencyReceipt, IdempotencyScope, IdempotencyScopeError, IdempotentExecution,
    MAX_PRINTABLE_IDEMPOTENCY_KEY_LEN, MAX_RECEIPT_CODE, MAX_SAFE_IDEMPOTENCY_KEY_LEN,
    MAX_SCOPE_KEY_LEN, MAX_SCOPE_KIND_LEN, MIN_RECEIPT_CODE, StoredIdempotencyRecord,
    compute_legacy_payload_sha256, compute_legacy_payload_sha256_bytes, compute_payload_sha256,
    compute_payload_sha256_bytes, evaluate_digest_binding, evaluate_digest_binding_with_legacy,
    evaluate_idempotency_replay, evaluate_idempotency_replay_with_legacy,
};
pub use tx::{
    DEFAULT_IDEMPOTENCY_TTL, DEFAULT_IDEMPOTENT_TX_MAX_ATTEMPTS, IdempotencyPrincipal,
    IdempotentAttemptDecision, IdempotentAttemptTransition, IdempotentTxConfig,
    MAX_IDEMPOTENT_TX_ATTEMPTS, RequestDigest, compute_receipt_expires_at,
};
