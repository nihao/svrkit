//! Backend-agnostic idempotency replay projection helper (zero sqlx backend types).

use serde::de::DeserializeOwned;
use svrkit_core::{
    DataIntegrityError, IdempotencyOutcome, IdempotencyReceipt, IdempotentExecution,
    StoredIdempotencyRecord, evaluate_idempotency_replay_with_legacy,
};

/// Raw receipt row decoded from a backend-specific `idempotency_receipts` table.
pub(crate) struct RawStoredReceipt {
    pub(crate) request_sha256: String,
    pub(crate) code: u16,
    pub(crate) payload_json: String,
}

/// Evaluates whether `stored` matches `(operation, request_sha256)` (or the optional pre-0.8.2
/// `legacy_request_sha256` during the rollout TTL window) and projects it into an
/// [`IdempotentExecution`] replay or mismatch, failing closed on corrupt persisted JSON.
pub(crate) fn project_replay<T: DeserializeOwned>(
    operation: &str,
    request_sha256: &str,
    legacy_request_sha256: Option<&str>,
    stored: RawStoredReceipt,
) -> Result<IdempotentExecution<IdempotencyReceipt<T>>, DataIntegrityError> {
    let record = StoredIdempotencyRecord {
        operation,
        request_digest: &stored.request_sha256,
        payload_json: &stored.payload_json,
    };
    match evaluate_idempotency_replay_with_legacy::<T>(
        operation,
        request_sha256,
        legacy_request_sha256,
        Some(record),
    )? {
        IdempotencyOutcome::Replay(payload) => Ok(IdempotentExecution::Replayed(
            IdempotencyReceipt::with_code(stored.code, payload),
        )),
        IdempotencyOutcome::Mismatch | IdempotencyOutcome::New => Ok(IdempotentExecution::Mismatch),
    }
}
