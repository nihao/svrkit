//! Unified SQL IAM error type and stateless transactional store handle ([`SqlIamStore`]).

use svrkit_core::{
    ApplicationError, ClassifyRetry, DataIntegrityError, RetryClass, contains_corrupt_fact,
};
use svrkit_db::DbError;
#[cfg(any(feature = "identity", feature = "access"))]
use svrkit_db::Migration;

#[cfg(feature = "identity")]
use crate::account::AccountError;
#[cfg(feature = "identity")]
use crate::identity::{IdentityRejectReason, SessionRejectReason};
use crate::port::IamStoreError;

/// Protocol-agnostic error returned by SQL IAM persistence operations.
///
/// Error messages never expose raw tokens or token digests.
#[derive(Debug, thiserror::Error)]
pub enum SqlIamError {
    #[cfg(feature = "identity")]
    #[error("account error: {0}")]
    Account(#[from] AccountError),

    #[cfg(feature = "identity")]
    #[error("identity verification rejected: {0}")]
    Identity(#[from] IdentityRejectReason),

    #[cfg(feature = "identity")]
    #[error("session rejected: {0}")]
    Session(#[from] SessionRejectReason),

    #[error("{entity} record not found")]
    NotFound { entity: &'static str },

    #[error("{entity} record already exists")]
    AlreadyExists { entity: &'static str },

    #[error("invalid IAM input for field `{field}`")]
    InvalidInput { field: &'static str },

    #[error("{0}")]
    Corrupt(#[from] DataIntegrityError),

    #[error("SQL IAM database error: {0}")]
    Db(#[from] DbError),
}

impl From<SqlIamError> for ApplicationError {
    fn from(err: SqlIamError) -> Self {
        match err {
            SqlIamError::InvalidInput { field } => {
                Self::bad_request("INVALID_IAM_INPUT", "Invalid IAM input")
                    .with_detail(format!("invalid field `{field}`"))
            }
            SqlIamError::NotFound { entity } => {
                Self::not_found("IAM_NOT_FOUND", format!("IAM {entity} not found"))
            }
            SqlIamError::AlreadyExists { entity } => {
                Self::conflict("IAM_ALREADY_EXISTS", format!("IAM {entity} already exists"))
            }
            #[cfg(feature = "identity")]
            SqlIamError::Account(err) => Self::from(err),
            #[cfg(feature = "identity")]
            SqlIamError::Identity(err) => {
                Self::unauthenticated("UNAUTHENTICATED", "Authentication required").with_source(err)
            }
            #[cfg(feature = "identity")]
            SqlIamError::Session(err) => {
                Self::unauthenticated("UNAUTHENTICATED", "Authentication required").with_source(err)
            }
            SqlIamError::Corrupt(fact) => Self::corrupt_fact(fact),
            SqlIamError::Db(err) => Self::from(err),
        }
    }
}

impl From<SqlIamError> for IamStoreError {
    fn from(err: SqlIamError) -> Self {
        match err {
            #[cfg(feature = "identity")]
            SqlIamError::Account(err) => Self::Account(err),
            #[cfg(feature = "identity")]
            SqlIamError::Identity(err) => Self::Identity(err),
            #[cfg(feature = "identity")]
            SqlIamError::Session(err) => Self::Session(err),
            SqlIamError::NotFound { entity } => Self::NotFound { entity },
            SqlIamError::AlreadyExists { entity } => Self::AlreadyExists { entity },
            SqlIamError::InvalidInput { field } => Self::InvalidInput { field },
            SqlIamError::Corrupt(fact) => Self::Corrupt(fact),
            SqlIamError::Db(err) => match err.retry_class() {
                RetryClass::Transient => Self::unavailable(err.to_string()),
                RetryClass::Permanent | RetryClass::UnknownOutcome => {
                    Self::internal(err.to_string())
                }
            },
        }
    }
}

impl ClassifyRetry for SqlIamError {
    fn retry_class(&self) -> RetryClass {
        if contains_corrupt_fact(self) {
            return RetryClass::Permanent;
        }
        match self {
            Self::Db(err) => err.retry_class(),
            _ => RetryClass::Permanent,
        }
    }
}

/// Stateless value-typed SQLite/PostgreSQL IAM persistence store operating on `&mut DbTx<'_>`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SqlIamStore;

impl SqlIamStore {
    #[must_use]
    pub const fn new() -> Self {
        Self
    }

    #[cfg(feature = "identity")]
    #[must_use]
    pub const fn identity_schema_ddl(&self) -> &'static str {
        super::ddl::IAM_IDENTITY_SCHEMA_DDL
    }

    #[cfg(feature = "identity")]
    #[must_use]
    pub const fn identity_migration(&self, version: i64) -> Migration {
        Migration::new(
            version,
            "create_iam_identity_tables",
            super::ddl::IAM_IDENTITY_SCHEMA_DDL,
        )
    }

    #[cfg(feature = "access")]
    #[must_use]
    pub const fn authz_audit_schema_ddl(&self) -> &'static str {
        super::ddl::IAM_AUTHZ_AUDIT_SCHEMA_DDL
    }

    #[cfg(feature = "access")]
    #[must_use]
    pub const fn authz_audit_migration(&self, version: i64) -> Migration {
        Migration::new(
            version,
            "create_iam_authz_audit_events",
            super::ddl::IAM_AUTHZ_AUDIT_SCHEMA_DDL,
        )
    }

    #[cfg(feature = "access")]
    #[must_use]
    pub const fn grants_schema_ddl(&self) -> &'static str {
        super::ddl::IAM_GRANTS_SCHEMA_DDL
    }

    #[cfg(feature = "access")]
    #[must_use]
    pub const fn grants_migration(&self, version: i64) -> Migration {
        Migration::new(
            version,
            "create_iam_grants",
            super::ddl::IAM_GRANTS_SCHEMA_DDL,
        )
    }
}
