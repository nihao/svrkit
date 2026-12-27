//! Native PostgreSQL persistence for `svrkit-iam` built as a blanket extension
//! ([`PgIamTxExt`]) over [`svrkit_pg::PgTxEnv`].
//!
//! All SQL statements strictly qualify table names with `"{schema}".<table>` so they execute
//! safely under `CatalogOnly` (`SET search_path = pg_catalog`).

mod accounts;
mod audit;
mod ddl;
mod grants;
mod sessions;

use svrkit_core::{
    ApplicationError, CommitPhase, DataIntegrityError, EpochMs, RetryClass, SafeDiagnosticError,
    contains_corrupt_fact,
};
use svrkit_pg::{PgError, PgIdentifierError, PgTxEnv};
use uuid::Uuid;

use crate::access::{GrantError, SodViolation};
use crate::identity::account::AccountError;
use crate::identity::{IdentityRejectReason, SessionRejectReason};

pub use ddl::{
    IAM_ACCOUNT_AUDIT_EVENTS_TABLE, IAM_ACCOUNTS_TABLE, IAM_AUTHZ_AUDIT_EVENTS_TABLE,
    IAM_EXTERNAL_IDENTITIES_TABLE, IAM_GRANTS_TABLE, IAM_PRINCIPAL_SNAPSHOTS_TABLE,
    IAM_SESSIONS_TABLE, iam_migration, iam_schema_ddl,
};
pub use sessions::{LoadedAccessSession, NewPgSession, RotatedPgSession};

/// Errors produced by [`PgIamRepo`] operations.
#[derive(Debug, thiserror::Error)]
pub enum IamPgError {
    #[error(transparent)]
    Account(#[from] AccountError),
    #[error(transparent)]
    Identity(#[from] IdentityRejectReason),
    #[error(transparent)]
    Session(#[from] SessionRejectReason),
    #[error(transparent)]
    Grant(#[from] GrantError),
    #[error(transparent)]
    SodViolation(#[from] SodViolation),
    /// RFC 9700 §4.14.2 replay or tampering was detected for `family_id`, and the entire session
    /// family has been marked revoked in the active transaction.
    ///
    /// **Callers MUST commit the transaction before returning `401 Unauthorized`** so the family
    /// revocation persists!
    #[error("refresh token replay detected for family {family_id}; session family revoked")]
    RefreshReplayDetected {
        session_id: Uuid,
        family_id: Uuid,
        subject_id: String,
        revoked_at: EpochMs,
    },
    #[error("{entity} not found")]
    NotFound { entity: &'static str },
    #[error("{entity} already exists")]
    AlreadyExists { entity: &'static str },
    #[error("invalid IAM input `{field}`: {reason}")]
    InvalidInput { field: &'static str, reason: String },
    #[error("corrupt IAM row: {0}")]
    Corrupt(#[from] DataIntegrityError),
    #[error(transparent)]
    Pg(#[from] PgError),
}

impl From<PgIdentifierError> for IamPgError {
    fn from(err: PgIdentifierError) -> Self {
        Self::Pg(PgError::InvalidIdentifier(err))
    }
}

impl SafeDiagnosticError for IamPgError {
    fn retry_class(&self, phase: CommitPhase) -> RetryClass {
        if contains_corrupt_fact(self) {
            return RetryClass::Permanent;
        }
        match self {
            Self::Pg(pg) => pg.retry_class(phase),
            Self::Account(_)
            | Self::Identity(_)
            | Self::Session(_)
            | Self::Grant(_)
            | Self::SodViolation(_)
            | Self::RefreshReplayDetected { .. }
            | Self::NotFound { .. }
            | Self::AlreadyExists { .. }
            | Self::InvalidInput { .. }
            | Self::Corrupt(_) => RetryClass::Permanent,
        }
    }
}

impl From<IamPgError> for ApplicationError {
    fn from(err: IamPgError) -> Self {
        match err {
            IamPgError::Account(e) => e.into(),
            IamPgError::Identity(e) => {
                Self::unauthenticated("UNAUTHENTICATED", "Authentication required").with_source(e)
            }
            IamPgError::Session(e) => {
                Self::unauthenticated("UNAUTHENTICATED", "Authentication required").with_source(e)
            }
            IamPgError::Grant(e) => e.into(),
            IamPgError::SodViolation(e) => e.into(),
            IamPgError::RefreshReplayDetected { .. } => {
                Self::unauthenticated("UNAUTHENTICATED", "Authentication required").with_source(err)
            }
            IamPgError::NotFound { entity } => {
                Self::not_found("IAM_NOT_FOUND", format!("IAM {entity} not found"))
            }
            IamPgError::AlreadyExists { entity } => {
                Self::conflict("IAM_ALREADY_EXISTS", format!("IAM {entity} already exists"))
            }
            IamPgError::InvalidInput { field, reason } => {
                Self::bad_request("INVALID_IAM_INPUT", "Invalid IAM input")
                    .with_detail(format!("field `{field}`: {reason}"))
            }
            IamPgError::Corrupt(fact) => Self::corrupt_fact(fact),
            IamPgError::Pg(pg) => pg.into(),
        }
    }
}

/// Blanket PostgreSQL extension trait adding `tx.iam()` to every [`PgTxEnv`] implementation so
/// domain mutations and IAM account/session/grant/audit operations commit in one ACID transaction.
pub trait PgIamTxExt: PgTxEnv {
    /// Returns a transaction-scoped IAM repository borrowing this transaction environment.
    fn iam(&mut self) -> PgIamRepo<'_, Self> {
        PgIamRepo { env: self }
    }
}

impl<T: PgTxEnv + ?Sized> PgIamTxExt for T {}

/// Transaction-scoped PostgreSQL repository for `svrkit-iam` created via [`PgIamTxExt::iam`].
pub struct PgIamRepo<'a, E: PgTxEnv + ?Sized> {
    pub(crate) env: &'a mut E,
}

/// Read-only PostgreSQL [`crate::tower::OpaqueSessionLoader`] backed by [`svrkit_pg::PgPoolHandle`].
///
/// Loads raw session facts without running `evaluate_identity`, so `AuthenticateLayer` evaluates
/// identity exactly once and preserves granular [`IdentityRejectReason`]s.
#[cfg(feature = "tower")]
#[derive(Debug, Clone)]
pub struct PgSessionLoader {
    pool: svrkit_pg::PgPoolHandle,
}

#[cfg(feature = "tower")]
impl PgSessionLoader {
    /// Creates a [`PgSessionLoader`] reading from `pool`'s default schema.
    #[must_use]
    pub const fn new(pool: svrkit_pg::PgPoolHandle) -> Self {
        Self { pool }
    }
}

#[cfg(feature = "tower")]
impl crate::tower::OpaqueSessionLoader for PgSessionLoader {
    async fn load_access_session(
        &self,
        access_token_hash: &str,
    ) -> Result<Option<crate::tower::OwnedIdentityFact>, crate::tower::AuthLookupError> {
        let mut tx = match self.pool.begin_read().await {
            Ok(tx) => tx,
            Err(err) if err.retry_class(CommitPhase::BeforeCommit) == RetryClass::Transient => {
                return Err(crate::tower::AuthLookupError::ServiceUnavailable);
            }
            Err(_) => return Err(crate::tower::AuthLookupError::Internal),
        };
        match tx.iam().load_access_session(access_token_hash).await {
            Ok(opt) => Ok(opt.map(|loaded| {
                loaded.into_owned_fact(crate::principal::PrincipalSource::OpaqueSession)
            })),
            Err(err) if err.retry_class(CommitPhase::BeforeCommit) == RetryClass::Transient => {
                Err(crate::tower::AuthLookupError::ServiceUnavailable)
            }
            Err(_) => Err(crate::tower::AuthLookupError::Internal),
        }
    }
}
