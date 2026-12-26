//! Unified SQLite + PostgreSQL IAM persistence adapter backed by `svrkit-db`.

#[cfg(feature = "access")]
mod audit;
mod ddl;
#[cfg(feature = "access")]
mod grants;
#[cfg(feature = "identity")]
mod identity;
mod pool;
mod store;
#[cfg(all(test, feature = "sqlite"))]
mod tests;

#[cfg(feature = "access")]
pub use audit::{IAM_AUTHZ_AUDIT_TABLE, MAX_AUTHZ_AUDIT_LIST_LIMIT};
#[cfg(feature = "identity")]
pub use ddl::IAM_IDENTITY_SCHEMA_DDL;
#[cfg(feature = "access")]
pub use ddl::{IAM_AUTHZ_AUDIT_SCHEMA_DDL, IAM_GRANTS_SCHEMA_DDL};
#[cfg(feature = "access")]
pub use grants::{IAM_GRANTS_TABLE, IAM_PRINCIPAL_SNAPSHOTS_TABLE};
#[cfg(feature = "identity")]
pub use identity::{
    IAM_ACCOUNTS_TABLE, IAM_EXTERNAL_IDENTITIES_TABLE, IAM_SESSIONS_TABLE, NewSqlSession,
    SqlRefreshOutcome,
};
pub use pool::SqlIamPoolStore;
pub use store::{SqlIamError, SqlIamStore};
