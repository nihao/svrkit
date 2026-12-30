//! Backend-agnostic idempotency replay projection helper (zero sqlx backend types).

use serde::de::DeserializeOwned;
use svrkit_core::{
    DataIntegrityError, IdempotencyReceipt, IdempotentExecution, MAX_RECEIPT_CODE,
    MIN_RECEIPT_CODE, StoredIdempotencyRecord, evaluate_idempotency_replay, is_valid_receipt_code,
};

/// Raw receipt row decoded from a backend-specific `idempotency_receipts` table.
pub(crate) struct RawStoredReceipt {
    pub(crate) request_sha256: String,
    pub(crate) code: u16,
    pub(crate) payload_json: String,
}

/// Validates that a persisted receipt `code` falls within `100..=599`, failing closed with
/// [`DataIntegrityError`] if out of range.
pub(crate) fn validate_persisted_receipt_code(
    table: &'static str,
    code: u16,
) -> Result<u16, DataIntegrityError> {
    if !is_valid_receipt_code(code) {
        return Err(DataIntegrityError::new(
            table,
            "status_code",
            format!(
                "persisted status_code {code} is outside valid range {MIN_RECEIPT_CODE}..={MAX_RECEIPT_CODE}"
            ),
        ));
    }
    Ok(code)
}

/// Evaluates whether `stored` matches `(operation, request_sha256)` and projects it into an
/// [`IdempotentExecution`] replay or mismatch, failing closed on corrupt persisted JSON or
/// out-of-range receipt status codes.
pub(crate) fn project_replay<T: DeserializeOwned>(
    operation: &str,
    request_sha256: &str,
    stored: RawStoredReceipt,
) -> Result<IdempotentExecution<IdempotencyReceipt<T>>, DataIntegrityError> {
    let code = validate_persisted_receipt_code("idempotency_receipts", stored.code)?;
    let record = StoredIdempotencyRecord {
        operation,
        request_digest: &stored.request_sha256,
        payload_json: &stored.payload_json,
    };
    match evaluate_idempotency_replay::<T>(operation, request_sha256, Some(record))? {
        Some(IdempotentExecution::Replayed(payload)) => Ok(IdempotentExecution::Replayed(
            IdempotencyReceipt::with_code(code, payload),
        )),
        Some(IdempotentExecution::Mismatch | IdempotentExecution::Executed(_)) | None => {
            Ok(IdempotentExecution::Mismatch)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn project_replay_rejects_out_of_range_receipt_codes_as_data_integrity() {
        for bad_code in [0_u16, 99, 600, u16::MAX] {
            let err = project_replay::<serde_json::Value>(
                "orders.create",
                "digest-1",
                RawStoredReceipt {
                    request_sha256: "digest-1".to_owned(),
                    code: bad_code,
                    payload_json: "{}".to_owned(),
                },
            )
            .expect_err("out-of-range code must fail closed");
            assert_eq!(err.entity, "idempotency_receipts");
            assert_eq!(err.field, "status_code");
        }
    }
}
