//! Error types and orphan-rule-compliant wrappers for `svrkit-postgres`.

use std::fmt;

use svrkit_core::{ApplicationError, DataIntegrityError, ErrorKind};
use thiserror::Error;

use crate::identifier::IdentifierError;
use crate::migrations::MigrationDrift;
use crate::unnest::UnnestBoundsError;

/// Local newtype around [`sqlx::Error`] enabling orphan-rule-compliant [`svrkit_core::ClassifyRetry`]
/// implementations without violating Rust's coherence rules.
#[derive(Debug)]
pub struct PgSqlxError(pub sqlx::Error);

impl PgSqlxError {
    #[must_use]
    pub fn into_inner(self) -> sqlx::Error {
        self.0
    }

    #[must_use]
    pub const fn as_inner(&self) -> &sqlx::Error {
        &self.0
    }
}

impl fmt::Display for PgSqlxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, f)
    }
}

impl std::error::Error for PgSqlxError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.0.source()
    }
}

impl From<sqlx::Error> for PgSqlxError {
    fn from(err: sqlx::Error) -> Self {
        Self(err)
    }
}

/// Top-level PostgreSQL adapter error covering pool configuration, role verification, migration
/// readiness, corrupt persisted rows, and underlying `sqlx` driver errors.
#[derive(Debug, Error)]
pub enum PgError {
    #[error("invalid PostgreSQL connection URL")]
    InvalidDatabaseUrl(#[source] sqlx::Error),
    #[error("pool max_connections must be greater than zero")]
    InvalidPoolSize,
    #[error("pool min_connections ({min}) exceeds max_connections ({max})")]
    InvalidMinConnections { min: u32, max: u32 },
    #[error("pool acquire_timeout must be greater than zero")]
    InvalidAcquireTimeout,
    #[error("invalid PostgreSQL application_name")]
    InvalidApplicationName,
    #[error(transparent)]
    Identifier(#[from] IdentifierError),
    #[error(transparent)]
    UnnestBounds(#[from] UnnestBoundsError),
    #[error("session search_path is not pinned to pg_catalog")]
    SearchPathNotPinned,
    #[error("PostgreSQL runtime role failed least-privilege verification: {violations:?}")]
    UnsafeRuntimeRole { violations: Vec<&'static str> },
    #[error("database migration inventory mismatch: {0}")]
    SchemaMismatch(#[from] MigrationDrift),
    #[error("corrupt persisted fact: {0}")]
    Corrupt(#[from] DataIntegrityError),
    #[error("PostgreSQL driver error: {0}")]
    Database(#[from] sqlx::Error),
    #[error("PostgreSQL migration error: {0}")]
    Migrate(#[from] sqlx::migrate::MigrateError),
}

impl From<PgError> for ApplicationError {
    fn from(err: PgError) -> Self {
        match err {
            PgError::Corrupt(fact) => Self::corrupt_fact(fact),
            other => Self::new(ErrorKind::Internal, "DATABASE_ERROR", "Database error")
                .with_source(other),
        }
    }
}

#[cfg(test)]
mod tests {
    use svrkit_core::{ClassifyRetry as _, ErrorExposure, RetryClass};

    use super::*;

    #[test]
    fn pg_error_to_application_error_preserves_semantic_kind_and_corrupt_exposure() {
        let corrupt = PgError::Corrupt(DataIntegrityError::new("receipts", "digest", "bad"));
        let app_corrupt: ApplicationError = corrupt.into();
        assert_eq!(app_corrupt.kind(), ErrorKind::Internal);
        assert!(app_corrupt.is_internal());
        assert!(app_corrupt.is_corrupt_fact());
        assert_eq!(app_corrupt.exposure(), ErrorExposure::CorruptFact);
        assert_eq!(app_corrupt.retry_class(), RetryClass::Permanent);

        let generic: ApplicationError = PgError::SearchPathNotPinned.into();
        assert_eq!(generic.kind(), ErrorKind::Internal);
        assert!(generic.is_internal());
        assert!(!generic.is_corrupt_fact());
        assert_eq!(generic.exposure(), ErrorExposure::RedactedInternal);
        assert_eq!(generic.retry_class(), RetryClass::Permanent);
    }
}
