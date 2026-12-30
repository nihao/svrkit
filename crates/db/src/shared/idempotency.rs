//! Backend-agnostic idempotency pre-validation and replay projection helpers (zero sqlx backend
//! types, `SK-AR-02` pure).

use std::time::Duration;

use serde::Serialize;
use serde::de::DeserializeOwned;
use svrkit_core::{
    DataIntegrityError, IdempotencyKey, IdempotencyPrincipal, IdempotencyPrincipalError,
    IdempotencyReceipt, IdempotentExecution, MAX_RECEIPT_CODE, MIN_RECEIPT_CODE, RequestDigest,
    StoredIdempotencyRecord, evaluate_idempotency_replay, is_valid_receipt_code,
    is_valid_visible_token,
};

/// Maximum UTF-8 byte length permitted for an idempotent operation identifier.
pub(crate) const MAX_IDEMPOTENCY_OPERATION_LEN: usize = 128;

/// Backend-agnostic pre-validation errors produced before opening an idempotent write transaction.
#[derive(Debug)]
pub(crate) enum IdempotencyPrepError {
    Principal(IdempotencyPrincipalError),
    InvalidConfig(String),
    Serialization(serde_json::Error),
}

/// Validated principal scope and optional canonical request digest prepared prior to entering the
/// transactional retry loop.
pub(crate) struct PreparedIdempotentTx {
    pub(crate) principal_scope: String,
    pub(crate) request_digest: Option<RequestDigest>,
}

/// Validates `principal`, `operation`, and `ttl`, and lazily computes the canonical JSON
/// [`RequestDigest`] only when `idempotency_key` is present and no precomputed digest was supplied.
pub(crate) fn prepare_idempotent_tx<Cmd: Serialize>(
    principal: IdempotencyPrincipal<'_>,
    operation: &str,
    ttl: Duration,
    idempotency_key: Option<&IdempotencyKey>,
    precomputed_digest: Option<&RequestDigest>,
    command: &Cmd,
) -> Result<PreparedIdempotentTx, IdempotencyPrepError> {
    let principal_scope = principal
        .format_scope()
        .map_err(IdempotencyPrepError::Principal)?;
    if !is_valid_visible_token(operation) || operation.len() > MAX_IDEMPOTENCY_OPERATION_LEN {
        return Err(IdempotencyPrepError::InvalidConfig(format!(
            "operation must be a valid non-empty ASCII token <= {MAX_IDEMPOTENCY_OPERATION_LEN} bytes"
        )));
    }
    if ttl.is_zero() {
        return Err(IdempotencyPrepError::InvalidConfig(
            "idempotency TTL must be greater than zero".to_owned(),
        ));
    }
    let request_digest = match (idempotency_key, precomputed_digest) {
        (None, _) => None,
        (Some(_), Some(d)) => Some(d.clone()),
        (Some(_), None) => Some(
            RequestDigest::from_canonical_json(command)
                .map_err(IdempotencyPrepError::Serialization)?,
        ),
    };
    Ok(PreparedIdempotentTx {
        principal_scope,
        request_digest,
    })
}

/// Validates that a caller-supplied write receipt `code` falls within `100..=599` before
/// persisting.
pub(crate) fn validate_write_receipt_code(code: u16) -> Result<u16, String> {
    if !is_valid_receipt_code(code) {
        return Err(format!(
            "invalid receipt status_code {code}: expected {MIN_RECEIPT_CODE}..={MAX_RECEIPT_CODE}"
        ));
    }
    Ok(code)
}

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

    #[test]
    fn prepare_idempotent_tx_validates_operation_ttl_and_write_codes() {
        let principal = IdempotencyPrincipal::SystemScope("billing");
        assert!(matches!(
            prepare_idempotent_tx(
                principal,
                "",
                Duration::from_secs(60),
                None,
                None,
                &serde_json::json!({}),
            ),
            Err(IdempotencyPrepError::InvalidConfig(_))
        ));
        let too_long = "a".repeat(MAX_IDEMPOTENCY_OPERATION_LEN + 1);
        assert!(matches!(
            prepare_idempotent_tx(
                principal,
                &too_long,
                Duration::from_secs(60),
                None,
                None,
                &serde_json::json!({}),
            ),
            Err(IdempotencyPrepError::InvalidConfig(_))
        ));
        assert!(matches!(
            prepare_idempotent_tx(
                principal,
                "orders.create",
                Duration::ZERO,
                None,
                None,
                &serde_json::json!({}),
            ),
            Err(IdempotencyPrepError::InvalidConfig(_))
        ));
        assert_eq!(validate_write_receipt_code(201).ok(), Some(201));
        assert!(validate_write_receipt_code(99).is_err());
        assert!(validate_write_receipt_code(600).is_err());
    }
}
