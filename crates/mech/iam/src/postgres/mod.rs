//! Schema-qualified PostgreSQL IAM persistence adapter for accounts, external identity links,
//! opaque access/refresh sessions (with RFC 9700 rotation & replay revocation), and authorization
//! audit events.

#[cfg(feature = "access")]
mod audit;
mod codec;
mod ddl;
#[cfg(feature = "identity")]
mod identity;
mod port_impl;
mod store;

#[cfg(test)]
mod tests;

#[cfg(feature = "access")]
pub use audit::MAX_AUTHZ_AUDIT_LIST_LIMIT;
#[cfg(feature = "identity")]
pub use identity::{NewPgSession, PgRefreshOutcome};
pub use port_impl::PgIamPoolStore;
#[cfg(feature = "access")]
pub(crate) use store::AUTHZ_AUDIT_TABLE_NAME;
#[cfg(feature = "identity")]
pub(crate) use store::SQLSTATE_FOREIGN_KEY_VIOLATION;
pub(crate) use store::{
    ACCOUNTS_TABLE_NAME, EXTERNAL_IDENTITIES_TABLE_NAME, SESSIONS_TABLE_NAME,
    SQLSTATE_UNIQUE_VIOLATION, is_sqlstate, quoted_table,
};
pub use store::{PgIamError, PgIamStore};
pub(crate) use svrkit_core::is_valid_token;
