//! In-transaction SQLite IAM persistence adapter delegating pure account lifecycle,
//! identity-binding verification, RFC 9700 refresh-token rotation, and authorization audit
//! contracts to `svrkit-iam`.

#[cfg(feature = "access")]
mod audit;
#[cfg(feature = "identity")]
mod identity;
mod port_impl;
mod store;

#[cfg(feature = "access")]
pub use audit::{
    IAM_AUTHZ_AUDIT_SCHEMA_DDL, IAM_AUTHZ_AUDIT_TABLE, MAX_AUTHZ_AUDIT_LIST_LIMIT,
    authz_audit_schema_migration, ensure_authz_audit_table,
};
#[cfg(feature = "identity")]
pub use identity::{
    IAM_ACCOUNTS_TABLE, IAM_EXTERNAL_IDENTITIES_TABLE, IAM_SCHEMA_DDL, IAM_SESSIONS_TABLE,
    NewSqliteSession, SqliteRefreshOutcome, bind_external_identity, create_account,
    ensure_iam_tables, iam_schema_migration, insert_session, invalidate_account_credentials,
    load_account, resolve_external_identity, revoke_all_account_sessions, revoke_session,
    rotate_refresh_token_hash, update_account_status, verify_access_token_hash,
};
pub use port_impl::SqliteIamPoolStore;
pub use store::{SqliteIamError, SqliteIamStore};
pub(crate) use store::{corrupt_column, decode_bool_flag, is_unique_constraint};
