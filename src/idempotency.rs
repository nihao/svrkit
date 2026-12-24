//! Pure, database-agnostic idempotency payload hashing and replay evaluation.

use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::crypto::{constant_time_eq, sha256_hex};

/// Result of evaluating a stored idempotency record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdempotencyOutcome<T> {
    /// No prior record exists; caller should execute the mutation and persist the result.
    Fresh,
    /// Exact `(endpoint, request_hash)` match found; caller should replay the cached response.
    Replay { status_code: u16, response: T },
}

/// Errors encountered when validating a previously stored idempotency record.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum StoredIdempotencyError {
    #[error("idempotency key reused with different request parameters")]
    Mismatch,
    #[error("corrupt stored idempotency status_code `{status}`")]
    CorruptStatusCode { status: i64 },
    #[error("corrupt stored idempotency response JSON: {reason}")]
    CorruptPayload { reason: String },
}

/// Computes a deterministic SHA-256 hex digest over the JSON serialization of `payload`.
pub fn compute_payload_sha256<P: Serialize>(payload: &P) -> Result<String, serde_json::Error> {
    let bytes = serde_json::to_vec(payload)?;
    Ok(sha256_hex(&bytes))
}

/// Evaluates a stored idempotency row against the incoming `(endpoint, request_hash)`.
///
/// - Rejects endpoint or hash mismatch with [`StoredIdempotencyError::Mismatch`].
/// - Rejects HTTP status codes outside `100..=599` with [`StoredIdempotencyError::CorruptStatusCode`].
/// - Rejects invalid JSON with [`StoredIdempotencyError::CorruptPayload`].
/// - Otherwise returns [`IdempotencyOutcome::Replay`].
pub fn evaluate_stored_idempotency<T: DeserializeOwned>(
    endpoint: &str,
    request_hash: &str,
    stored_endpoint: &str,
    stored_hash: &str,
    status_i64: i64,
    response_json: &str,
) -> Result<IdempotencyOutcome<T>, StoredIdempotencyError> {
    if stored_endpoint != endpoint
        || !constant_time_eq(stored_hash.as_bytes(), request_hash.as_bytes())
    {
        return Err(StoredIdempotencyError::Mismatch);
    }

    let status_code = u16::try_from(status_i64)
        .ok()
        .filter(|&code| (100..=599).contains(&code))
        .ok_or(StoredIdempotencyError::CorruptStatusCode { status: status_i64 })?;

    let response: T = serde_json::from_str(response_json).map_err(|err| {
        StoredIdempotencyError::CorruptPayload {
            reason: err.to_string(),
        }
    })?;

    Ok(IdempotencyOutcome::Replay {
        status_code,
        response,
    })
}

#[cfg(test)]
mod tests {
    use serde::{Deserialize, Serialize};

    use super::*;

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    struct Req {
        id: String,
        qty: u32,
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    struct Resp {
        order_id: String,
    }

    #[test]
    fn compute_payload_sha256_is_deterministic_and_distinct() {
        let a = Req {
            id: "item-1".into(),
            qty: 1,
        };
        let b = Req {
            id: "item-1".into(),
            qty: 2,
        };
        let h1 = compute_payload_sha256(&a).unwrap();
        let h2 = compute_payload_sha256(&a).unwrap();
        let h3 = compute_payload_sha256(&b).unwrap();
        assert_eq!(h1, h2);
        assert_eq!(h1.len(), 64);
        assert_ne!(h1, h3);
    }

    #[test]
    fn evaluate_stored_idempotency_handles_replay_mismatch_and_corruption() {
        let payload = Resp {
            order_id: "ord-42".into(),
        };
        let json = serde_json::to_string(&payload).unwrap();

        let replay: IdempotencyOutcome<Resp> = evaluate_stored_idempotency(
            "POST /orders",
            "hash-a",
            "POST /orders",
            "hash-a",
            201,
            &json,
        )
        .unwrap();
        assert_eq!(
            replay,
            IdempotencyOutcome::Replay {
                status_code: 201,
                response: payload,
            }
        );

        assert_eq!(
            evaluate_stored_idempotency::<Resp>(
                "POST /orders",
                "hash-a",
                "POST /orders",
                "hash-b",
                201,
                &json,
            ),
            Err(StoredIdempotencyError::Mismatch)
        );
        assert_eq!(
            evaluate_stored_idempotency::<Resp>(
                "POST /orders",
                "hash-a",
                "POST /other",
                "hash-a",
                201,
                &json,
            ),
            Err(StoredIdempotencyError::Mismatch)
        );
        assert_eq!(
            evaluate_stored_idempotency::<Resp>(
                "POST /orders",
                "hash-a",
                "POST /orders",
                "hash-a",
                999,
                &json,
            ),
            Err(StoredIdempotencyError::CorruptStatusCode { status: 999 })
        );
        assert_eq!(
            evaluate_stored_idempotency::<Resp>(
                "POST /orders",
                "hash-a",
                "POST /orders",
                "hash-a",
                99,
                &json,
            ),
            Err(StoredIdempotencyError::CorruptStatusCode { status: 99 })
        );
        assert!(matches!(
            evaluate_stored_idempotency::<Resp>(
                "POST /orders",
                "hash-a",
                "POST /orders",
                "hash-a",
                200,
                "{not-json",
            ),
            Err(StoredIdempotencyError::CorruptPayload { .. })
        ));
    }
}
