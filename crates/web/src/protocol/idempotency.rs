//! HTTP protocol mapping (`422` vs `409`) for idempotency key mismatch outcomes.

use svrkit_core::{ApplicationError, IdempotentExecution};

/// Standard HTTP request header carrying a client-generated idempotency key.
pub const HEADER_IDEMPOTENCY_KEY: &str = "idempotency-key";

/// Standard HTTP response header set to `"true"` when a persisted receipt is replayed.
pub const HEADER_IDEMPOTENCY_REPLAYED: &str = "idempotency-replayed";

/// Policy controlling the HTTP error category returned when an idempotency key is reused
/// with a different operation or request digest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Hash)]
pub enum IdempotencyMismatchPolicy {
    /// Semantic domain rejection (`422 Unprocessable Entity`, `IDEMPOTENCY_KEY_REUSED`).
    #[default]
    Rejected422,
    /// Conflict response (`409 Conflict`, `IDEMPOTENCY_KEY_REUSED`).
    Conflict409,
}

impl IdempotencyMismatchPolicy {
    /// Returns the HTTP status code associated with this mismatch policy (`422` or `409`).
    #[must_use]
    pub const fn status_code(self) -> u16 {
        match self {
            Self::Rejected422 => 422,
            Self::Conflict409 => 409,
        }
    }

    /// Converts a mismatch under this policy into the corresponding [`ApplicationError`].
    #[must_use]
    pub fn to_application_error(self) -> ApplicationError {
        match self {
            Self::Rejected422 => ApplicationError::validation(
                "IDEMPOTENCY_KEY_REUSED",
                "Idempotency key reused with different request parameters",
            ),
            Self::Conflict409 => ApplicationError::conflict(
                "IDEMPOTENCY_KEY_REUSED",
                "Idempotency key reused with different request parameters",
            ),
        }
    }

    /// Projects a pure [`IdempotentExecution<T>`] under this HTTP mismatch policy:
    /// - [`IdempotentExecution::Executed`] -> `Ok((receipt, false))`
    /// - [`IdempotentExecution::Replayed`] -> `Ok((receipt, true))`
    /// - [`IdempotentExecution::Mismatch`] -> `Err(self.to_application_error())`
    pub fn resolve_execution<T>(
        self,
        execution: IdempotentExecution<T>,
    ) -> Result<(T, bool), ApplicationError> {
        match execution {
            IdempotentExecution::Executed(receipt) => Ok((receipt, false)),
            IdempotentExecution::Replayed(receipt) => Ok((receipt, true)),
            IdempotentExecution::Mismatch => Err(self.to_application_error()),
        }
    }
}

#[cfg(test)]
mod tests {
    use svrkit_core::ErrorKind;

    use crate::protocol::problem::http_status;

    use super::*;

    #[test]
    fn mismatch_policy_maps_422_and_409_outcomes_cleanly() {
        assert_eq!(
            IdempotencyMismatchPolicy::default(),
            IdempotencyMismatchPolicy::Rejected422
        );
        assert_eq!(IdempotencyMismatchPolicy::Rejected422.status_code(), 422);
        assert_eq!(IdempotencyMismatchPolicy::Conflict409.status_code(), 409);

        let err_422 = IdempotencyMismatchPolicy::Rejected422.to_application_error();
        assert_eq!(err_422.kind(), ErrorKind::Validation);
        assert_eq!(http_status(&err_422).as_u16(), 422);
        assert_eq!(err_422.code(), "IDEMPOTENCY_KEY_REUSED");

        let err_409 = IdempotencyMismatchPolicy::Conflict409.to_application_error();
        assert_eq!(err_409.kind(), ErrorKind::Conflict);
        assert_eq!(http_status(&err_409).as_u16(), 409);
        assert_eq!(err_409.code(), "IDEMPOTENCY_KEY_REUSED");

        assert_eq!(
            IdempotencyMismatchPolicy::Rejected422
                .resolve_execution(IdempotentExecution::Executed(7_u32))
                .unwrap(),
            (7, false)
        );
        assert_eq!(
            IdempotencyMismatchPolicy::Conflict409
                .resolve_execution(IdempotentExecution::Replayed(42_u32))
                .unwrap(),
            (42, true)
        );

        let mismatch_422 = IdempotencyMismatchPolicy::Rejected422
            .resolve_execution::<u32>(IdempotentExecution::Mismatch)
            .unwrap_err();
        assert_eq!(http_status(&mismatch_422).as_u16(), 422);

        let mismatch_409 = IdempotencyMismatchPolicy::Conflict409
            .resolve_execution::<u32>(IdempotentExecution::Mismatch)
            .unwrap_err();
        assert_eq!(http_status(&mismatch_409).as_u16(), 409);
    }
}
