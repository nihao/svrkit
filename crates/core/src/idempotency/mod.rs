//! Pure, protocol- and database-agnostic idempotency key/principal validation, canonical request
//! digest, transactional retry state machine, and replay evaluation.

mod key_replay;
mod tx;

pub use key_replay::{
    DEFAULT_RECEIPT_CODE, IdempotencyKey, IdempotencyKeyCharset, IdempotencyKeyError,
    IdempotencyPolicy, IdempotencyPrincipalError, IdempotencyReceipt, IdempotencyReceiptCodeError,
    IdempotentExecution, MAX_PRINTABLE_IDEMPOTENCY_KEY_LEN, MAX_RECEIPT_CODE,
    MAX_SAFE_IDEMPOTENCY_KEY_LEN, MAX_SYSTEM_SCOPE_LEN, MIN_RECEIPT_CODE, StoredIdempotencyRecord,
    compute_payload_sha256, compute_payload_sha256_bytes, evaluate_digest_binding,
    evaluate_idempotency_replay, is_valid_receipt_code,
};
pub use tx::{
    DEFAULT_IDEMPOTENCY_TTL, DEFAULT_IDEMPOTENT_TX_MAX_ATTEMPTS, IdempotencyPrincipal,
    IdempotentAttemptDecision, IdempotentAttemptTransition, IdempotentTxConfig,
    MAX_IDEMPOTENT_TX_ATTEMPTS, RequestDigest, compute_receipt_expires_at,
};
